import asyncio
import inspect
import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from foep.normalize.schema import Evidence

logger = logging.getLogger(__name__)


@dataclass
class AgentTask:
    """Unit of work dispatched by FOEPDirector to a collector agent."""

    source: str
    handler: Callable[..., Any]
    args: Tuple[Any, ...] = field(default_factory=tuple)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    timeout: Optional[float] = 30.0
    label: str = ""

    @property
    def task_name(self) -> str:
        return self.label or self.source


@dataclass
class AgentResult:
    """Outcome of a single agent execution managed by FOEPDirector."""

    source: str
    task_name: str
    evidence: List[Evidence] = field(default_factory=list)
    error: Optional[str] = None
    timed_out: bool = False


class FOEPDirector:
    """
    Director-Agent orchestrator for concurrent, isolated evidence collection.

    Dispatches independent collector agents asynchronously via asyncio while
    bounding concurrency and isolating failures so one source never blocks or
    contaminates another.
    """

    def __init__(self, max_concurrency: int = 8, default_timeout: float = 30.0):
        self.max_concurrency = max(1, max_concurrency)
        self.default_timeout = default_timeout

    def _invoke_handler(self, task: AgentTask) -> List[Evidence]:
        raw = task.handler(*task.args, **task.kwargs)
        if raw is None:
            return []
        if isinstance(raw, list):
            return raw
        if isinstance(raw, Iterable):
            return list(raw)
        return [raw]

    def _run_in_daemon_thread(self, task: AgentTask) -> "asyncio.Future[List[Evidence]]":
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[List[Evidence]] = loop.create_future()

        def _worker() -> None:
            try:
                result = self._invoke_handler(task)
            except BaseException as exc:
                try:
                    if not fut.done() and not loop.is_closed():
                        loop.call_soon_threadsafe(fut.set_exception, exc)
                except RuntimeError:
                    pass
            else:
                try:
                    if not fut.done() and not loop.is_closed():
                        loop.call_soon_threadsafe(fut.set_result, result)
                except RuntimeError:
                    pass

        thread = threading.Thread(
            target=_worker, name=f"foep-agent-{task.source}", daemon=True
        )
        thread.start()
        return fut

    async def _run_task(
        self, task: AgentTask, semaphore: asyncio.Semaphore
    ) -> AgentResult:
        timeout = task.timeout if task.timeout is not None else self.default_timeout
        async with semaphore:
            try:
                if inspect.iscoroutinefunction(task.handler):
                    coro = task.handler(*task.args, **task.kwargs)
                    raw = await asyncio.wait_for(coro, timeout=timeout)
                    items = list(raw) if raw is not None else []
                else:
                    items = await asyncio.wait_for(
                        self._run_in_daemon_thread(task),
                        timeout=timeout,
                    )

                validated = [item for item in items if isinstance(item, Evidence)]
                logger.info(
                    f"Agent [{task.task_name}] completed with {len(validated)} evidence item(s)"
                )
                return AgentResult(
                    source=task.source,
                    task_name=task.task_name,
                    evidence=validated,
                )
            except asyncio.TimeoutError:
                logger.warning(f"Agent [{task.task_name}] timed out after {timeout}s")
                return AgentResult(
                    source=task.source,
                    task_name=task.task_name,
                    error=f"Timed out after {timeout}s",
                    timed_out=True,
                )
            except Exception as e:
                logger.error(f"Agent [{task.task_name}] failed: {e}")
                return AgentResult(
                    source=task.source,
                    task_name=task.task_name,
                    error=str(e),
                )

    async def dispatch(self, tasks: List[AgentTask]) -> List[AgentResult]:
        """Run all agent tasks concurrently with bounded concurrency."""
        if not tasks:
            return []
        semaphore = asyncio.Semaphore(self.max_concurrency)
        logger.info(
            f"Director dispatching {len(tasks)} agent task(s) "
            f"(max_concurrency={self.max_concurrency})"
        )
        results = await asyncio.gather(
            *(self._run_task(task, semaphore) for task in tasks)
        )
        return list(results)

    def dispatch_sync(self, tasks: List[AgentTask]) -> List[AgentResult]:
        """Synchronous wrapper for running concurrent agent tasks from CLI or sync callers."""
        if not tasks:
            return []
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.dispatch(tasks))

        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(self.dispatch(tasks))
        finally:
            loop.close()

    @staticmethod
    def collect_evidence(results: List[AgentResult]) -> List[Evidence]:
        """Flatten validated Evidence items from a list of AgentResult objects."""
        items: List[Evidence] = []
        for res in results:
            items.extend(res.evidence)
        return items
