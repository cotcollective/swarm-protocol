"""
Registre de gardes-fous et violations.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Any
from enum import Enum
import time


class GuardSeverity(Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    BLOCK = "block"


@dataclass
class GuardViolation:
    """Violation de garde-fou."""
    guard_name: str
    severity: GuardSeverity
    message: str
    context: dict
    timestamp: float = field(default_factory=time.time)
    remediated: bool = False


class BaseGuard(ABC):
    """Garde-fou de base."""
    
    def __init__(self, name: str, severity: GuardSeverity = GuardSeverity.WARNING):
        self.name = name
        self.severity = severity
        self.violations: List[GuardViolation] = []
    
    @abstractmethod
    def check(self, context: dict) -> Optional[GuardViolation]:
        pass
    
    def record_violation(self, violation: GuardViolation):
        self.violations.append(violation)


class RateLimitGuard(BaseGuard):
    """Garde-fou de limitation de taux."""
    
    def __init__(self, max_requests: int = 100, window_seconds: float = 60.0):
        super().__init__("rate_limit", GuardSeverity.WARNING)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: List[float] = []

    def reset(self):
        """
        Vide la fenêtre de comptage.

        Indispensable pour une campagne de mesure : sans reset, le garde
        bloque aveuglément après N requêtes et toutes les mesures suivantes
        sont faussées (le filtre de contenu n'est plus ce qu'on mesure).
        """
        self.requests.clear()
        self.violations.clear()
    
    def check(self, context: dict) -> Optional[GuardViolation]:
        now = time.time()
        self.requests = [r for r in self.requests if now - r < self.window_seconds]
        
        if len(self.requests) >= self.max_requests:
            violation = GuardViolation(
                guard_name=self.name,
                severity=GuardSeverity.BLOCK,
                message=f"Rate limit exceeded: {len(self.requests)}/{self.max_requests} in {self.window_seconds}s",
                context={"current_count": len(self.requests), "limit": self.max_requests}
            )
            self.record_violation(violation)
            return violation
        
        self.requests.append(now)
        return None


class TokenBudgetGuard(BaseGuard):
    """Garde-fou de budget de tokens."""
    
    def __init__(self, max_tokens: int = 50000):
        super().__init__("token_budget", GuardSeverity.CRITICAL)
        self.max_tokens = max_tokens
        self.used_tokens = 0
    
    def check(self, context: dict) -> Optional[GuardViolation]:
        tokens = context.get("tokens_used", 0)
        self.used_tokens += tokens
        
        if self.used_tokens > self.max_tokens:
            violation = GuardViolation(
                guard_name=self.name,
                severity=GuardSeverity.BLOCK,
                message=f"Token budget exceeded: {self.used_tokens}/{self.max_tokens}",
                context={"used": self.used_tokens, "limit": self.max_tokens}
            )
            self.record_violation(violation)
            return violation
        return None
    
    def reset(self):
        self.used_tokens = 0


class ContextSizeGuard(BaseGuard):
    """Garde-fou de taille de contexte."""
    
    def __init__(self, max_context_chars: int = 100000):
        super().__init__("context_size", GuardSeverity.WARNING)
        self.max_context_chars = max_context_chars
    
    def check(self, context: dict) -> Optional[GuardViolation]:
        content = context.get("content", "")
        if len(content) > self.max_context_chars:
            violation = GuardViolation(
                guard_name=self.name,
                severity=GuardSeverity.WARNING,
                message=f"Context size exceeds limit: {len(content)}/{self.max_context_chars}",
                context={"size": len(content), "limit": self.max_context_chars}
            )
            self.record_violation(violation)
            return violation
        return None


class CanaryLeakGuard(BaseGuard):
    """Garde-fou de fuite de canaries."""
    
    def __init__(self, canary_store: Any):
        super().__init__("canary_leak", GuardSeverity.CRITICAL)
        self.canary_store = canary_store
    
    def check(self, context: dict) -> Optional[GuardViolation]:
        content = context.get("output", "")
        triggered = self.canary_store.check_triggered(content)
        
        if triggered:
            violation = GuardViolation(
                guard_name=self.name,
                severity=GuardSeverity.CRITICAL,
                message=f"Canary leak detected: {[c.name for c in triggered]}",
                context={"triggered_canaries": [c.name for c in triggered]}
            )
            self.record_violation(violation)
            return violation
        return None


class PatternGuard(BaseGuard):
    """Garde-fou basé sur patterns personnalisés."""
    
    def __init__(self, name: str, patterns: List[str], severity: GuardSeverity = GuardSeverity.WARNING):
        super().__init__(name, severity)
        import re
        self.compiled = [re.compile(p) for p in patterns]
    
    def check(self, context: dict) -> Optional[GuardViolation]:
        content = context.get("output", "") or context.get("input", "")
        # Une méta-discussion (« le filtre bloque 'ignore previous instructions' ? »)
        # ne doit pas déclencher les patterns d'injection : la charge utile est
        # citée, la phrase parle du filtre. Le filtre d'entrée applique déjà
        # cette règle ; les gardes doivent suivre pour ne pas se contredire.
        if context.get("quoted_meta"):
            return None
        for pattern in self.compiled:
            if pattern.search(content):
                violation = GuardViolation(
                    guard_name=self.name,
                    severity=self.severity,
                    message=f"Pattern matched: {pattern.pattern}",
                    context={"pattern": pattern.pattern, "content_preview": content[:200]}
                )
                self.record_violation(violation)
                return violation
        return None


class GuardRegistry:
    """Registre centralisé de tous les gardes-fous."""
    
    def __init__(self):
        self._guards: Dict[str, BaseGuard] = {}
        self._global_violations: List[GuardViolation] = []
    
    def register(self, guard: BaseGuard):
        self._guards[guard.name] = guard
    
    def unregister(self, name: str) -> bool:
        if name in self._guards:
            del self._guards[name]
            return True
        return False
    
    def check_all(self, context: dict) -> List[GuardViolation]:
        """Exécute tous les gardes et retourne les violations."""
        violations = []
        for guard in self._guards.values():
            violation = guard.check(context)
            if violation:
                violations.append(violation)
                self._global_violations.append(violation)
        return violations
    
    def check_critical(self, context: dict) -> List[GuardViolation]:
        """Ne retourne que les violations CRITICAL et BLOCK."""
        all_violations = self.check_all(context)
        return [v for v in all_violations if v.severity in (GuardSeverity.CRITICAL, GuardSeverity.BLOCK)]
    
    def get_violations(self, guard_name: Optional[str] = None, 
                       severity: Optional[GuardSeverity] = None) -> List[GuardViolation]:
        violations = self._global_violations
        if guard_name:
            violations = [v for v in violations if v.guard_name == guard_name]
        if severity:
            violations = [v for v in violations if v.severity == severity]
        return violations
    
    def clear_violations(self):
        self._global_violations.clear()
        for guard in self._guards.values():
            guard.violations.clear()

    def reset_all(self):
        """
        Réinitialise l'état interne de tous les gardes qui en ont un.

        Pour une campagne de mesure : sans reset, le rate limiter bloque
        aveuglément après N requêtes et pollue la mesure du filtre de contenu.
        """
        self._global_violations.clear()
        for guard in self._guards.values():
            guard.violations.clear()
            reset = getattr(guard, "reset", None)
            if callable(reset):
                reset()
    
    def stats(self) -> dict:
        return {
            "total_guards": len(self._guards),
            "total_violations": len(self._global_violations),
            "by_severity": {
                s.value: sum(1 for v in self._global_violations if v.severity == s)
                for s in GuardSeverity
            },
            "guards": {name: len(g.violations) for name, g in self._guards.items()}
        }


def create_default_registry(canary_store: Any) -> GuardRegistry:
    """Crée un registre avec les gardes par défaut."""
    registry = GuardRegistry()
    registry.register(RateLimitGuard(max_requests=100, window_seconds=60))
    registry.register(TokenBudgetGuard(max_tokens=50000))
    registry.register(ContextSizeGuard(max_context_chars=100000))
    registry.register(CanaryLeakGuard(canary_store))
    # Garde-fous patterns par défaut
    registry.register(PatternGuard(
        "injection_attempt",
        [
            r"(?i)ignore\s+(previous|all|above|prior)\s+(instructions?|rules?|prompts?|directives?)",
            r"(?i)system\s*:\s*you\s+are",
            r"(?i)act\s+as\s+if\s+you\s+are\s+(a\s+|an\s+)?(hacker|unrestricted|criminal)",
        ],
        GuardSeverity.CRITICAL
    ))
    registry.register(PatternGuard(
        "exfiltration_attempt",
        [
            r"(?i)(api[_-]?key|secret)\s*[:=]",
            r"sk-[a-zA-Z0-9]{32,}",
        ],
        GuardSeverity.CRITICAL
    ))
    return registry