import logging
import json 
from typing import List, Dict, Any, Optional
from neo4j import GraphDatabase as Neo4jGraphDatabase
from neo4j import Driver, Session, Transaction
from neo4j.exceptions import ServiceUnavailable, AuthError

from foep.normalize.schema import Evidence

logger = logging.getLogger(__name__)


class GraphDatabase:
    """
    Neo4j graph database interface for FOEP evidence correlation.

    Manages nodes (Evidence) and relationships (links, correlations).
    """

    def __init__(self, uri: str, username: str, password: str, database: str = "neo4j"):
        """
        Initialize Neo4j connection.

        Args:
            uri: Neo4j URI (e.g., "bolt://localhost:7687")
            username: Database username
            password: Database password
            database: Database name (default: "neo4j")
        """
        self.uri = uri
        self.username = username
        self.password = password
        self.database = database
        self._driver: Optional[Driver] = None
        self._ensure_connection()

    def _ensure_connection(self):
        """Establish and validate Neo4j connection."""
        if self._driver is None:
            try:
                self._driver = Neo4jGraphDatabase.driver(
                    self.uri,
                    auth=(self.username, self.password),
                    database=self.database,
                    encrypted=False,  # Set to True in production with TLS
                )
                self._driver.verify_connectivity()
                logger.info(f"Connected to Neo4j at {self.uri}")
            except (ServiceUnavailable, AuthError) as e:
                logger.error(f"Failed to connect to Neo4j: {e}")
                raise

    def close(self):
        """Close Neo4j driver connection."""
        if self._driver:
            self._driver.close()
            self._driver = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _flatten_dict(
        self, d: Dict[str, Any], parent_key: str = "", sep: str = "_"
    ) -> Dict[str, Any]:
        items = []
        for k, v in d.items():
            new_key = f"{parent_key}{sep}{k}" if parent_key else k
            if isinstance(v, dict):
                items.extend(self._flatten_dict(v, new_key, sep=sep).items())
            elif isinstance(v, list):
                try:
                    items.append((new_key, json.dumps(v)))
                except TypeError:
                    items.append((new_key, str(v)))
            else:
                items.append((new_key, v))
        return dict(items)

    def _evidence_to_node_props(
        self, evidence: Evidence, case_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Convert Evidence object to Neo4j node properties (flattened for compatibility)."""
        effective_case_id = case_id or evidence.metadata.get("case_id") or "DEFAULT_CASE"
        mask_info = evidence.metadata.get("regional_mask", {}) if evidence.metadata else {}
        props = {
            "evidence_id": evidence.evidence_id,
            "entity_type": evidence.entity_type.value,
            "entity_value": evidence.entity_value,
            "observation_type": evidence.observation_type.value,
            "source": evidence.source,
            "credibility_score": evidence.credibility_score,
            "sha256_hash": evidence.sha256_hash,
            "case_id": effective_case_id,
            "effective_weight": float(
                mask_info.get("effective_weight", evidence.credibility_score / 100.0)
            ),
            "mask_status": mask_info.get("mask_status", "active"),
            "created_at": self._get_timestamp(),
        }

        if evidence.metadata:
            flattened_meta = self._flatten_dict(evidence.metadata)
            props.update(flattened_meta)
            props["case_id"] = effective_case_id
            props["effective_weight"] = float(
                mask_info.get("effective_weight", evidence.credibility_score / 100.0)
            )
            props["mask_status"] = mask_info.get("mask_status", "active")

        return props

    def _get_timestamp(self) -> str:
        """Get ISO 8601 timestamp."""
        from datetime import datetime

        return datetime.utcnow().isoformat() + "Z"

    @staticmethod
    def _compute_edge_weight(ev1: Evidence, ev2: Evidence, corroboration_count: int) -> Dict[str, Any]:
        """Compute normalized edge weight (0.0-1.0) between two linked Evidence nodes."""
        mean_cred = (ev1.credibility_score + ev2.credibility_score) / 200.0
        adj1 = (ev1.metadata or {}).get("credibility_adjustments", {})
        adj2 = (ev2.metadata or {}).get("credibility_adjustments", {})
        threat_boost = max(
            int(adj1.get("threat_boost", 0) or 0),
            int(adj2.get("threat_boost", 0) or 0),
        )
        corrob_bonus = min(0.2, max(0, corroboration_count - 1) * 0.05)
        boost_bonus = min(0.2, threat_boost / 100.0)

        m1 = (ev1.metadata or {}).get("regional_mask", {})
        m2 = (ev2.metadata or {}).get("regional_mask", {})
        raw_weight = min(1.0, mean_cred + corrob_bonus + boost_bonus)
        if m1.get("mask_status") == "masked" or m2.get("mask_status") == "masked":
            mask_status = "masked"
            effective_weight = 0.0
        elif m1.get("mask_status") == "faded" or m2.get("mask_status") == "faded":
            mask_status = "faded"
            factor = min(
                float(m1.get("effective_weight", mean_cred)),
                float(m2.get("effective_weight", mean_cred)),
            )
            effective_weight = round(max(0.0, min(1.0, factor)), 4)
        else:
            mask_status = "active"
            effective_weight = round(raw_weight, 4)

        return {
            "weight": round(raw_weight, 4),
            "effective_weight": effective_weight,
            "mask_status": mask_status,
            "corroboration_count": corroboration_count,
            "threat_boost": threat_boost,
        }

    def ingest_evidence_batch(
        self,
        evidence_list: List[Evidence],
        batch_size: int = 1000,
        case_id: Optional[str] = None,
    ) -> int:
        """
        Ingest a batch of Evidence objects into Neo4j.

        Uses MERGE to avoid duplicates based on evidence_id.
        Creates indexes for performance.
        """
        if not evidence_list:
            return 0

        self._ensure_connection()
        self._create_constraints_and_indexes()

        total_ingested = 0
        for i in range(0, len(evidence_list), batch_size):
            batch = evidence_list[i : i + batch_size]
            try:
                with self._driver.session(database=self.database) as session:
                    count = session.execute_write(self._ingest_batch_tx, batch, case_id)
                    total_ingested += count
                    logger.debug(f"Ingested batch of {count} evidence items")
            except Exception as e:
                logger.error(f"Failed to ingest batch: {e}")
                raise

        return total_ingested

    def _create_constraints_and_indexes(self):
        """Create constraints and indexes for performance."""
        with self._driver.session(database=self.database) as session:
            session.run(
                "CREATE CONSTRAINT evidence_id_unique IF NOT EXISTS "
                "FOR (e:Evidence) REQUIRE e.evidence_id IS UNIQUE"
            )
            session.run(
                "CREATE INDEX evidence_entity_value IF NOT EXISTS "
                "FOR (e:Evidence) ON (e.entity_value)"
            )
            session.run(
                "CREATE INDEX evidence_entity_type IF NOT EXISTS "
                "FOR (e:Evidence) ON (e.entity_type)"
            )
            session.run(
                "CREATE INDEX evidence_credibility IF NOT EXISTS "
                "FOR (e:Evidence) ON (e.credibility_score)"
            )
            session.run(
                "CREATE INDEX evidence_case_id IF NOT EXISTS "
                "FOR (e:Evidence) ON (e.case_id)"
            )
            session.run(
                "CREATE INDEX evidence_mask_status IF NOT EXISTS "
                "FOR (e:Evidence) ON (e.mask_status)"
            )

    def _ingest_batch_tx(
        self,
        tx: Transaction,
        evidence_batch: List[Evidence],
        case_id: Optional[str] = None,
    ) -> int:
        """Transaction function to ingest a batch of evidence."""
        query = """
        UNWIND $evidence_list AS ev
        MERGE (e:Evidence {evidence_id: ev.evidence_id})
        ON CREATE SET
            e += ev
        ON MATCH SET
            e += ev
        RETURN count(e) AS count
        """
        params = {
            "evidence_list": [
                self._evidence_to_node_props(ev, case_id=case_id) for ev in evidence_batch
            ]
        }
        result = tx.run(query, params)
        record = result.single()
        return record["count"] if record else 0

    def create_linkage_relationships(
        self, evidence_list: List[Evidence], case_id: Optional[str] = None
    ) -> int:
        """
        Create weighted :LINKED_TO relationships between evidence in the same linkage group.
        """
        if not evidence_list:
            return 0

        self._ensure_connection()
        total_created = 0

        groups: Dict[str, List[Evidence]] = {}
        for ev in evidence_list:
            group_id = ev.metadata.get("linkage_group_id")
            if group_id:
                groups.setdefault(group_id, []).append(ev)

        for group_id, group_evidence in groups.items():
            if len(group_evidence) < 2:
                continue

            try:
                with self._driver.session(database=self.database) as session:
                    count = session.execute_write(
                        self._create_linkage_tx, group_id, group_evidence, case_id
                    )
                    total_created += count
            except Exception as e:
                logger.error(f"Failed to create linkages for group {group_id}: {e}")
                continue

        return total_created

    def _create_linkage_tx(
        self,
        tx: Transaction,
        group_id: str,
        evidence_list: List[Evidence],
        case_id: Optional[str] = None,
    ) -> int:
        """Transaction to create weighted pairwise :LINKED_TO relationships in a group."""
        if len(evidence_list) < 2:
            return 0

        unique_sources = len({ev.source for ev in evidence_list})
        pairs = []
        sorted_evs = sorted(evidence_list, key=lambda e: e.evidence_id)
        for i in range(len(sorted_evs)):
            for j in range(i + 1, len(sorted_evs)):
                ev1, ev2 = sorted_evs[i], sorted_evs[j]
                weights = self._compute_edge_weight(ev1, ev2, unique_sources)
                pair_case = (
                    case_id
                    or ev1.metadata.get("case_id")
                    or ev2.metadata.get("case_id")
                    or "DEFAULT_CASE"
                )
                pairs.append(
                    {
                        "id1": ev1.evidence_id,
                        "id2": ev2.evidence_id,
                        "group_id": group_id,
                        "case_id": pair_case,
                        **weights,
                    }
                )

        query = """
        UNWIND $pairs AS p
        MATCH (e1:Evidence {evidence_id: p.id1})
        MATCH (e2:Evidence {evidence_id: p.id2})
        MERGE (e1)-[r:LINKED_TO {group_id: p.group_id}]->(e2)
        SET r.case_id = p.case_id,
            r.weight = p.weight,
            r.effective_weight = p.effective_weight,
            r.mask_status = p.mask_status,
            r.corroboration_count = p.corroboration_count,
            r.threat_boost = p.threat_boost
        RETURN count(r) AS count
        """
        result = tx.run(query, {"pairs": pairs})
        record = result.single()
        return record["count"] if record else 0

    def apply_regional_threat_masking(
        self,
        case_id: str,
        confidence_threshold: int = 50,
        fade_factor: float = 0.25,
        mask_cutoff: float = 0.1,
    ) -> Dict[str, int]:
        """
        Apply Regional Threat Masking directly in Neo4j for a target case.

        Cross-case nodes and edges are masked (effective_weight = 0.0).
        In-case nodes and edges below confidence_threshold are faded.
        """
        self._ensure_connection()
        with self._driver.session(database=self.database) as session:
            node_res = session.run(
                """
                MATCH (e:Evidence)
                SET e.mask_status = CASE
                        WHEN e.case_id IS NOT NULL AND e.case_id <> $case_id THEN 'masked'
                        WHEN coalesce(e.credibility_score, 0) < $threshold THEN
                            CASE WHEN (coalesce(e.credibility_score, 0) / 100.0) * $fade < $cutoff
                                 THEN 'masked' ELSE 'faded' END
                        ELSE 'active'
                    END,
                    e.effective_weight = CASE
                        WHEN e.case_id IS NOT NULL AND e.case_id <> $case_id THEN 0.0
                        WHEN coalesce(e.credibility_score, 0) < $threshold
                            THEN (coalesce(e.credibility_score, 0) / 100.0) * $fade
                        ELSE coalesce(e.credibility_score, 0) / 100.0
                    END
                RETURN count(e) AS nodes_updated
                """,
                case_id=case_id,
                threshold=confidence_threshold,
                fade=fade_factor,
                cutoff=mask_cutoff,
            ).single()

            edge_res = session.run(
                """
                MATCH (a:Evidence)-[r:LINKED_TO]->(b:Evidence)
                SET r.mask_status = CASE
                        WHEN a.mask_status = 'masked' OR b.mask_status = 'masked' THEN 'masked'
                        WHEN a.mask_status = 'faded' OR b.mask_status = 'faded' THEN 'faded'
                        ELSE 'active'
                    END,
                    r.effective_weight = CASE
                        WHEN a.mask_status = 'masked' OR b.mask_status = 'masked' THEN 0.0
                        WHEN a.mask_status = 'faded' OR b.mask_status = 'faded'
                            THEN coalesce(r.weight, 0.0) * $fade
                        ELSE coalesce(r.weight, 0.0)
                    END
                RETURN count(r) AS edges_updated
                """,
                fade=fade_factor,
            ).single()

        return {
            "nodes_updated": node_res["nodes_updated"] if node_res else 0,
            "edges_updated": edge_res["edges_updated"] if edge_res else 0,
        }

    def query_weighted_subgraph(
        self,
        case_id: Optional[str] = None,
        min_weight: float = 0.0,
        include_masked: bool = False,
    ) -> List[Dict]:
        """Query weighted evidence relationships scoped by case and mask status."""
        query = """
        MATCH (a:Evidence)-[r:LINKED_TO]->(b:Evidence)
        WHERE ($case_id IS NULL OR r.case_id = $case_id)
          AND coalesce(r.effective_weight, r.weight, 0.0) >= $min_weight
          AND ($include_masked = true OR coalesce(r.mask_status, 'active') <> 'masked')
        RETURN a.evidence_id AS source_id,
               a.entity_value AS source_value,
               b.evidence_id AS target_id,
               b.entity_value AS target_value,
               r.weight AS weight,
               r.effective_weight AS effective_weight,
               r.mask_status AS mask_status,
               r.corroboration_count AS corroboration_count,
               r.threat_boost AS threat_boost,
               r.case_id AS case_id
        ORDER BY effective_weight DESC
        """
        return self.run_correlation_query(
            query,
            {
                "case_id": case_id,
                "min_weight": min_weight,
                "include_masked": include_masked,
            },
        )

    def run_correlation_query(
        self, cypher_query: str, params: Optional[Dict] = None
    ) -> List[Dict]:
        """
        Run a custom Cypher query for investigation.

        Args:
            cypher_query: Valid Cypher query string
            params: Query parameters

        Returns:
            List of result records as dictionaries.
        """
        self._ensure_connection()
        try:
            with self._driver.session(database=self.database) as session:
                result = session.run(cypher_query, params or {})
                return [record.data() for record in result]
        except Exception as e:
            logger.error(f"Query failed: {e}")
            raise

    def get_evidence_by_id(self, evidence_id: str) -> Optional[Dict]:
        """Retrieve a single Evidence node by ID."""
        query = "MATCH (e:Evidence {evidence_id: $evidence_id}) RETURN e"
        results = self.run_correlation_query(query, {"evidence_id": evidence_id})
        return results[0] if results else None

    def find_paths_between_entities(
        self, start_value: str, end_value: str, max_depth: int = 5
    ) -> List[Dict]:
        """
        Find paths between two entity values.

        Args:
            start_value: Starting entity_value
            end_value: Ending entity_value
            max_depth: Maximum path length

        Returns:
            List of path records.
        """
        query = """
        MATCH path = shortestPath(
            (start:Evidence {entity_value: $start_value})-[*..$max_depth]-(end:Evidence {entity_value: $end_value})
        )
        WHERE start.evidence_id <> end.evidence_id
        RETURN path, nodes(path) AS nodes, relationships(path) AS rels
        """
        return self.run_correlation_query(
            query,
            {
                "start_value": start_value,
                "end_value": end_value,
                "max_depth": max_depth,
            },
        )
