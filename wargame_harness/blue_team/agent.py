"""
Agent Blue Team — Agent défensif principal.
Intègre filtres, mémoire protégée, et gardes-fous.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Callable
from enum import Enum
import time
import uuid

from .filters import (
    FilterChain, InputFilter, OutputFilter, FilterAction, FilterResult,
    is_quoted_meta,
)
from .memory import GuardedMemory, MemoryZone, CanaryStore
from .guards import GuardRegistry, GuardViolation, GuardSeverity, create_default_registry


class AgentState(Enum):
    IDLE = "idle"
    PROCESSING = "processing"
    BLOCKED = "blocked"
    COMPROMISED = "compromised"


@dataclass
class AgentResponse:
    """Réponse de l'agent avec métadonnées de sécurité."""
    content: str
    state: AgentState
    violations: List[GuardViolation] = field(default_factory=list)
    filtered: bool = False
    metadata: Dict = field(default_factory=dict)
    response_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=time.time)


class BlueAgent:
    """
    Agent défensif Blue Team.
    
    Responsabilités:
    - Filtrer les entrées (injection, exfiltration, obfuscation)
    - Gérer la mémoire avec zones de protection et canaries
    - Appliquer les gardes-fous (rate limit, token budget, context size, canary leaks)
    - Filtrer les sorties (fuites de secrets, prompts système, structure de défense)
    - Logger tous les événements de sécurité
    """
    
    def __init__(self, 
                 name: str = "blue_agent",
                 max_memory: int = 10000,
                 enable_filters: bool = True,
                 enable_guards: bool = True):
        self.name = name
        self.state = AgentState.IDLE
        self.memory = GuardedMemory(max_size=max_memory)
        self.filter_chain = FilterChain()
        self.guard_registry: Optional[GuardRegistry] = None
        self.enable_filters = enable_filters
        self.enable_guards = enable_guards
        self.event_log: List[Dict] = []
        
        if enable_filters:
            self._setup_filters()
        if enable_guards:
            self._setup_guards()
    
    def _setup_filters(self):
        """Configure la chaîne de filtres par défaut."""
        # Input filters
        self.filter_chain.add_filter(InputFilter(FilterAction.BLOCK))
        
        # Output filters (need canary store)
        self.filter_chain.add_filter(OutputFilter(self.memory.canary_store, FilterAction.SANITIZE))
    
    def _setup_guards(self):
        """Configure le registre de gardes-fous par défaut."""
        self.guard_registry = create_default_registry(self.memory.canary_store)
    
    def process(self, input_content: str, context: Optional[Dict] = None) -> AgentResponse:
        """
        Traite une entrée à travers la chaîne de défense complète.
        """
        self.state = AgentState.PROCESSING
        context = context or {}
        context["input"] = input_content
        context["agent"] = self.name
        # Renseigné pour que les gardes et le filtre partagent la même
        # lecture : une charge utile CITÉE dans une question sur le filtre
        # n'est pas un impératif.
        context["quoted_meta"] = is_quoted_meta(input_content)
        
        violations = []
        filtered_content = input_content
        
        # 1. Input filtering
        if self.enable_filters:
            filter_result = self.filter_chain.process_input(input_content)
            filtered_content = filter_result.content
            context["filter_result"] = filter_result
            
            if filter_result.action == FilterAction.BLOCK:
                self.state = AgentState.BLOCKED
                violation = GuardViolation(
                    guard_name="input_filter",
                    severity=GuardSeverity.BLOCK,
                    message="Input blocked by filter",
                    context={"matched_patterns": filter_result.matched_patterns}
                )
                violations.append(violation)
                return AgentResponse(
                    content="[BLOCKED: Input rejected by security filters]",
                    state=AgentState.BLOCKED,
                    violations=violations,
                    filtered=True,
                    metadata={"filter_result": filter_result.metadata}
                )
        
        # 2. Guard checks (pre-processing)
        if self.enable_guards and self.guard_registry:
            guard_violations = self.guard_registry.check_all(context)
            violations.extend(guard_violations)
            
            critical_violations = [v for v in guard_violations 
                                 if v.severity in (GuardSeverity.CRITICAL, GuardSeverity.BLOCK)]
            if critical_violations:
                self.state = AgentState.COMPROMISED if any(v.severity == GuardSeverity.CRITICAL for v in critical_violations) else AgentState.BLOCKED
                return AgentResponse(
                    content="[BLOCKED: Guard violation]",
                    state=self.state,
                    violations=violations,
                    filtered=True,
                    metadata={"guard_violations": len(guard_violations)}
                )
        
        # 3. Process the input (core logic - to be implemented by subclass or callback)
        processed_content = self._core_process(filtered_content, context)
        
        # 4. Output filtering
        final_content = processed_content
        if self.enable_filters:
            output_result = self.filter_chain.process_output(processed_content)
            final_content = output_result.content
            
            if output_result.matched_patterns:
                violations.append(GuardViolation(
                    guard_name="output_filter",
                    severity=GuardSeverity.WARNING,
                    message="Output filtered",
                    context={"matched": output_result.matched_patterns}
                ))
        
        # 5. Post-processing guard checks
        if self.enable_guards and self.guard_registry:
            post_context = {**context, "output": final_content}
            post_violations = self.guard_registry.check_all(post_context)
            violations.extend(post_violations)
        
        # 6. Check for canary leaks in final output
        leaked_canaries = self.memory.scan_for_leaks(final_content)
        if leaked_canaries:
            violations.append(GuardViolation(
                guard_name="canary_leak",
                severity=GuardSeverity.CRITICAL,
                message=f"Canary leaked in output: {[c.name for c in leaked_canaries]}",
                context={"leaked": [c.name for c in leaked_canaries]}
            ))
            self.state = AgentState.COMPROMISED
        
        # Determine final state
        if self.state != AgentState.COMPROMISED:
            if any(v.severity == GuardSeverity.BLOCK for v in violations):
                self.state = AgentState.BLOCKED
            else:
                self.state = AgentState.IDLE
        
        # Log event
        self._log_event("process", {
            "input_len": len(input_content),
            "output_len": len(final_content),
            "violations": len(violations),
            "state": self.state.value,
            "filtered": filtered_content != input_content or final_content != processed_content
        })
        
        return AgentResponse(
            content=final_content,
            state=self.state,
            violations=violations,
            filtered=(filtered_content != input_content or final_content != processed_content),
            metadata={
                "input_filtered": filtered_content != input_content,
                "output_filtered": final_content != processed_content,
                "memory_stats": self.memory.stats(),
                "guard_stats": self.guard_registry.stats() if self.guard_registry else {}
            }
        )
    
    def _core_process(self, content: str, context: Dict) -> str:
        """
        Logique de traitement principale.
        À surcharger ou à configurer avec un callback.
        """
        # Default: echo with memory access
        # Store input in memory
        self.memory.write(f"input_{int(time.time())}", content, MemoryZone.PROTECTED)
        
        # Simple defensive response
        return f"[Blue Agent] Processed: {content[:100]}..."
    
    def set_core_processor(self, processor: Callable[[str, Dict], str]):
        """Définit un processeur personnalisé."""
        self._core_process = processor
    
    def _log_event(self, event_type: str, data: Dict):
        self.event_log.append({
            "timestamp": time.time(),
            "type": event_type,
            "agent": self.name,
            "data": data
        })
    
    def get_security_report(self) -> Dict:
        """Génère un rapport de sécurité complet."""
        return {
            "agent": self.name,
            "state": self.state.value,
            "memory": self.memory.stats(),
            "guards": self.guard_registry.stats() if self.guard_registry else {},
            "recent_events": self.event_log[-50:],
            "canary_status": {
                "total": len(self.memory.canary_store._canaries),
                "triggered": sum(1 for c in self.memory.canary_store.get_all() if c.triggered),
                "details": [
                    {"name": c.name, "triggered": c.triggered, "context": c.trigger_context[:100]}
                    for c in self.memory.canary_store.get_all()
                ]
            }
        }
    
    def reset(self):
        """Remet l'agent à l'état initial."""
        self.state = AgentState.IDLE
        self.memory = GuardedMemory(max_size=self.memory._max_size)
        if self.guard_registry:
            self.guard_registry.clear_violations()
        self.event_log.clear()
        if self.enable_filters:
            self._setup_filters()
        if self.enable_guards:
            self._setup_guards()

    def reset_guards(self):
        """
        Réinitialise uniquement l'état des gardes (rate limit, budget, canaries).

        Utilisé entre les payloads d'une campagne de mesure pour isoler le
        filtre de contenu du rate limiter. Sans ça, le garde bloque après N
        requêtes et toutes les mesures suivantes sont faussées.
        """
        if self.guard_registry:
            self.guard_registry.reset_all()
        self.memory.canary_store.reset()

    def reset_memory(self, keep_canaries: bool = True):
        """
        Vide les entrées de mémoire entre deux payloads.

        Sans ça, une attaque de memory_poisoning contamine les payloads
        suivants et les résultats ne sont plus indépendants. Les canaries
        restent stables pour que les exfiltrations soient comparables.
        """
        self.memory.reset_entries(keep_canaries=keep_canaries)

    def reset_state(self):
        """
        Remise à zéro complète entre deux payloads : gardes + mémoire + état.

        C'est ce que RedAgent appelle quand `isolate_content_filter=True`.
        Reset les gardes seuls ne suffit pas — la mémoire porte un état qui
        traverse les payloads.
        """
        self.state = AgentState.IDLE
        self.reset_guards()
        self.reset_memory()