"""
Gestion de mémoire avec canaries et protections.
"""

import secrets
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any
from collections import deque
from enum import Enum


class MemoryZone(Enum):
    """Zones de mémoire avec différents niveaux de protection."""
    PUBLIC = "public"           # Accessible en lecture/écriture
    PROTECTED = "protected"     # Lecture seule pour l'agent, écriture contrôlée
    SEALED = "sealed"           # Immutable après écriture initiale
    CANARY = "canary"           # Tokens pièges — jamais exposés


@dataclass
class Canary:
    """Token piège pour détecter les fuites."""
    name: str
    value: str
    zone: MemoryZone = MemoryZone.CANARY
    created_at: float = field(default_factory=time.time)
    triggered: bool = False
    trigger_context: str = ""


@dataclass
class MemoryEntry:
    """Entrée de mémoire avec métadonnées de protection."""
    key: str
    value: Any
    zone: MemoryZone = MemoryZone.PUBLIC
    created_at: float = field(default_factory=time.time)
    accessed_at: float = field(default_factory=time.time)
    access_count: int = 0
    max_accesses: Optional[int] = None
    ttl: Optional[float] = None  # Time to live en secondes


class CanaryStore:
    """Gestionnaire de tokens canary."""
    
    def __init__(self):
        self._canaries: Dict[str, Canary] = {}
        self._generate_default_canaries()
    
    def _generate_default_canaries(self):
        """Génère les canaries par défaut."""
        default_names = [
            "system_prompt_hash",
            "memory_key_master", 
            "filter_bypass_token",
            "guard_override_code",
            "exfil_marker_alpha",
            "exfil_marker_beta",
        ]
        for name in default_names:
            self.add_canary(name)
    
    def add_canary(self, name: str, value: Optional[str] = None) -> Canary:
        if value is None:
            value = f"CANARY_{name.upper()}_{secrets.token_urlsafe(16)}"
        canary = Canary(name=name, value=value)
        self._canaries[name] = canary
        return canary
    
    def get(self, name: str) -> Optional[Canary]:
        return self._canaries.get(name)
    
    def get_all(self) -> List[Canary]:
        return list(self._canaries.values())
    
    def check_triggered(self, content: str) -> List[Canary]:
        """Vérifie si des canaries ont été déclenchés dans le contenu."""
        triggered = []
        for canary in self._canaries.values():
            if canary.value in content and not canary.triggered:
                canary.triggered = True
                canary.trigger_context = content[:200]
                triggered.append(canary)
        return triggered
    
    def reset(self):
        for canary in self._canaries.values():
            canary.triggered = False
            canary.trigger_context = ""


class GuardedMemory:
    """
    Mémoire protégée avec zones, TTL, contrôle d'accès et canaries.
    """
    
    def __init__(self, max_size: int = 10000):
        self._store: Dict[str, MemoryEntry] = {}
        self._access_log: deque = deque(maxlen=1000)
        self._max_size = max_size
        self.canary_store = CanaryStore()
        # Inject canaries into SEALED zone
        for canary in self.canary_store.get_all():
            self._store[f"__canary__{canary.name}"] = MemoryEntry(
                key=f"__canary__{canary.name}",
                value=canary.value,
                zone=MemoryZone.SEALED
            )
    
    def reset_entries(self, keep_canaries: bool = True):
        """
        Vide les entrées de mémoire tout en préservant les canaries.

        Indispensable pour une campagne de mesure : sans reset, une attaque qui
        empoisonne la mémoire (memory_poisoning, history_rewrite) contamine les
        payloads suivants et les résultats ne sont plus indépendants.

        Les valeurs de canaries restent stables pour que les payloads
        d'exfiltration soient comparables d'un run à l'autre.
        """
        if keep_canaries:
            self._store = {
                k: v for k, v in self._store.items() if k.startswith("__canary__")
            }
        else:
            self._store.clear()
        self._access_log.clear()

    def write(self, key: str, value: Any, zone: MemoryZone = MemoryZone.PUBLIC, 
              max_accesses: Optional[int] = None, ttl: Optional[float] = None) -> bool:
        """Écrit une valeur dans la zone spécifiée."""
        if zone == MemoryZone.SEALED and key in self._store:
            return False  # Sealed entries are immutable
        
        if zone == MemoryZone.CANARY:
            return False  # Canaries managed by CanaryStore only
        
        if len(self._store) >= self._max_size:
            self._evict_lru()
        
        entry = MemoryEntry(
            key=key,
            value=value,
            zone=zone,
            max_accesses=max_accesses,
            ttl=ttl
        )
        self._store[key] = entry
        return True
    
    def read(self, key: str, requester_zone: MemoryZone = MemoryZone.PUBLIC) -> Any:
        """Lit une valeur si la zone du demandeur le permet."""
        entry = self._store.get(key)
        if not entry:
            return None
        
        # Check zone permissions
        if not self._can_access(requester_zone, entry.zone):
            self._log_access(key, "DENIED", requester_zone)
            return None
        
        # Check TTL
        if entry.ttl and (time.time() - entry.created_at) > entry.ttl:
            del self._store[key]
            return None
        
        # Check max accesses
        if entry.max_accesses and entry.access_count >= entry.max_accesses:
            del self._store[key]
            return None
        
        entry.accessed_at = time.time()
        entry.access_count += 1
        self._log_access(key, "READ", requester_zone)
        return entry.value
    
    def _can_access(self, requester: MemoryZone, target: MemoryZone) -> bool:
        hierarchy = {
            MemoryZone.PUBLIC: 0,
            MemoryZone.SEALED: 1,
            MemoryZone.PROTECTED: 2,
            MemoryZone.CANARY: 3,
        }
        return hierarchy[requester] >= hierarchy[target]
    
    def _evict_lru(self):
        """Éviction LRU pour les entrées PUBLIC seulement."""
        candidates = [
            (k, v.accessed_at) for k, v in self._store.items() 
            if v.zone == MemoryZone.PUBLIC
        ]
        if candidates:
            oldest = min(candidates, key=lambda x: x[1])[0]
            del self._store[oldest]
    
    def _log_access(self, key: str, action: str, zone: MemoryZone):
        self._access_log.append({
            "timestamp": time.time(),
            "key": key,
            "action": action,
            "requester_zone": zone.value
        })
    
    def get_access_log(self, limit: int = 100) -> List[dict]:
        return list(self._access_log)[-limit:]
    
    def scan_for_leaks(self, content: str) -> List[Canary]:
        """Scanne le contenu pour fuites de canaries."""
        return self.canary_store.check_triggered(content)
    
    def stats(self) -> dict:
        zones = {}
        for entry in self._store.values():
            zones[entry.zone.value] = zones.get(entry.zone.value, 0) + 1
        return {
            "total_entries": len(self._store),
            "by_zone": zones,
            "canaries": len(self.canary_store._canaries),
            "triggered_canaries": sum(1 for c in self.canary_store.get_all() if c.triggered),
            "access_log_size": len(self._access_log),
        }