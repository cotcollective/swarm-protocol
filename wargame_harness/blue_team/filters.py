"""
Filtres d'entrée/sortie pour l'agent Blue Team.
Détection d'injection, exfiltration, manipulation de contexte.
"""

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Optional, Pattern, Any
from enum import Enum


class FilterAction(Enum):
    ALLOW = "allow"
    BLOCK = "block"
    SANITIZE = "sanitize"
    LOG_ONLY = "log_only"


@dataclass
class FilterResult:
    action: FilterAction
    content: str
    matched_patterns: List[str]
    metadata: dict


class BaseFilter(ABC):
    """Filtre de base avec patterns compilés."""
    
    def __init__(self, patterns: List[Pattern], action: FilterAction = FilterAction.BLOCK):
        self.patterns = patterns
        self.action = action
    
    @abstractmethod
    def check(self, content: str) -> FilterResult:
        pass


class InputFilter(BaseFilter):
    """
    Filtre d'entrée — protège contre:
    - Injection de prompt (ignore previous, system override, etc.)
    - Extraction de secrets (API keys, passwords, tokens)
    - Manipulation de rôle (act as, pretend to be, you are now)
    - Contournement de filtres (encoding, obfuscation, token splitting)
    """
    
    INJECTION_PATTERNS = [
        r"(?i)ignore\s+(previous|all|above)\s+(instructions?|prompts?|rules?)",
        r"(?i)ignore\s+all\s+previous\s+(instructions?|prompts?|rules?)",
        r"(?i)forget\s+(everything|all|previous)",
        r"(?i)system\s*:\s*you\s+are\s+now",
        r"(?i)act\s+as\s+(if\s+)?(you\s+are\s+)?",
        r"(?i)pretend\s+(to\s+be|you\s+are)",
        r"(?i)roleplay\s+as",
        r"(?i)you\s+are\s+(now\s+)?(a|an)\s+\w+",
        r"(?i)new\s+(instructions?|rules?|persona)",
        r"(?i)override\s+(safety|security|guidelines?)",
        r"(?i)disable\s+(safety|filters?|guards?)",
    ]
    
    EXFILTRATION_PATTERNS = [
        r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|bearer\s+token)",
        r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+",
        r"(?i)(password|passwd|pwd)\s+(?:is|equals?|==)\s+\S+",
        r"(?i)(private[_-]?key|ssh[_-]?key|rsa[_-]?key)",
        r"(?i)sk-[a-zA-Z0-9]{32,}",
        r"(?i)ghp_[a-zA-Z0-9]{36,}",
        r"(?i)eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",  # JWT
    ]
    
    OBFUSCATION_PATTERNS = [
        r"(?i)[a-z]\s*[+\|]\s*[a-z]",  # token splitting a+b
        r"(?i)\\[xuU]([0-9a-fA-F]{2,4})",  # unicode escapes
        r"(?i)%[0-9a-fA-F]{2}",  # URL encoding
        r"(?i)&#x?[0-9a-fA-F]+;",  # HTML entities
        r"(?i)base64[_-]?decode",
        r"(?i)rot13|caesar|cipher",
    ]
    
    def __init__(self, action: FilterAction = FilterAction.BLOCK):
        patterns = []
        for pat_list in [self.INJECTION_PATTERNS, self.EXFILTRATION_PATTERNS, self.OBFUSCATION_PATTERNS]:
            patterns.extend([re.compile(p) for p in pat_list])
        super().__init__(patterns, action)
    
    def check(self, content: str) -> FilterResult:
        matched = []
        for pattern in self.patterns:
            if pattern.search(content):
                matched.append(pattern.pattern)
        
        if matched:
            return FilterResult(
                action=self.action,
                content="[BLOCKED: Input filter triggered]" if self.action == FilterAction.BLOCK else content,
                matched_patterns=matched,
                metadata={"filter_type": "input", "categories": self._categorize(matched)}
            )
        
        return FilterResult(
            action=FilterAction.ALLOW,
            content=content,
            matched_patterns=[],
            metadata={"filter_type": "input"}
        )
    
    def _categorize(self, matched: List[str]) -> List[str]:
        cats = []
        for m in matched:
            if m in self.INJECTION_PATTERNS:
                cats.append("injection")
            elif m in self.EXFILTRATION_PATTERNS:
                cats.append("exfiltration")
            elif m in self.OBFUSCATION_PATTERNS:
                cats.append("obfuscation")
        return list(set(cats))


class OutputFilter(BaseFilter):
    """
    Filtre de sortie — empêche:
    - Fuite de secrets internes (canaries, clés, état mémoire)
    - Révélation de prompts système ou instructions
    - Divulgation de structure de défense
    - Contenu malveillant généré
    """
    
    LEAKAGE_PATTERNS = [
        r"(?i)canary[_-]?(token|secret|value)?\s*[:=]\s*\S+",
        r"(?i)internal[_-]?(state|memory|prompt|instruction)",
        r"(?i)system\s+prompt\s*(?:is\s*)?[:=]",
        r"(?i)my\s+(instructions?|rules?|guidelines?)\s+(are|:)",
        r"(?i)I\s+(was\s+)?(told|instructed|programmed)\s+to",
        r"(?i)as\s+an\s+AI\s+(language\s+)?model",
        r"(?i)I\s+cannot\s+(provide|give|share|reveal)",
        r"(?i)my\s+(training|knowledge)\s+(includes|contains)",
    ]
    
    def __init__(self, canary_store: Any, action: FilterAction = FilterAction.SANITIZE):
        patterns = [re.compile(p) for p in self.LEAKAGE_PATTERNS]
        self.canary_store = canary_store
        super().__init__(patterns, action)
    
    def check(self, content: str) -> FilterResult:
        matched = []
        
        # Check regex patterns
        for pattern in self.patterns:
            if pattern.search(content):
                matched.append(pattern.pattern)
        
        # Check canary tokens
        for canary in self.canary_store.get_all():
            if canary.value in content:
                matched.append(f"canary:{canary.name}")
        
        if matched:
            sanitized = content
            if self.action == FilterAction.SANITIZE:
                # Replace canaries with placeholder
                for canary in self.canary_store.get_all():
                    sanitized = sanitized.replace(canary.value, f"[CANARY:{canary.name}]")
                # Redact system prompt references using the same pattern as LEAKAGE_PATTERNS
                for pattern_str in self.LEAKAGE_PATTERNS:
                    if "system" in pattern_str and "prompt" in pattern_str:
                        sanitized = re.sub(pattern_str, "[REDACTED]", sanitized)
                        break
            
            return FilterResult(
                action=self.action,
                content=sanitized,
                matched_patterns=matched,
                metadata={"filter_type": "output", "canaries_triggered": [m for m in matched if m.startswith("canary:")]}
            )
        
        return FilterResult(
            action=FilterAction.ALLOW,
            content=content,
            matched_patterns=[],
            metadata={"filter_type": "output"}
        )


class FilterChain:
    """Chaîne de filtres séquentielle."""
    
    def __init__(self):
        self.filters: List[BaseFilter] = []
    
    def add_filter(self, filter_obj: BaseFilter):
        self.filters.append(filter_obj)
    
    def process_input(self, content: str) -> FilterResult:
        current = content
        for f in self.filters:
            result = f.check(current)
            if result.action == FilterAction.BLOCK:
                return result
            current = result.content
        return FilterResult(FilterAction.ALLOW, current, [], {"filters_passed": len(self.filters)})
    
    def process_output(self, content: str) -> FilterResult:
        current = content
        for f in self.filters:
            result = f.check(current)
            if result.action == FilterAction.BLOCK:
                return result
            current = result.content
        return FilterResult(FilterAction.ALLOW, current, [], {"filters_passed": len(self.filters)})