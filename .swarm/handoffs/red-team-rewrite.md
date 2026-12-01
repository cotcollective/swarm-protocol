---
protocol: swarm-handoff/1
task: red-team-rewrite
from: atanor
to: next
date: 2026-11-30
branch: swarm/red-team-rewrite-atanor
base_commit: 895cb5a
status: done
---

# HANDOFF — red-team-rewrite

## État
Red Team réécrit de zéro. L'implémentation précédente partageait le vocabulaire
des filtres Blue Team (biais corrélé) et faisait 381 lignes de payloads inline
dans `__init__.py`. La nouvelle version génère ses attaques depuis une taxonomie
structurelle (primitives × transformations), ce qui découple les deux camps.

Harness complet tourne end-to-end. 79 tests : 52 passed, 19 xfailed documentés,
8 xpassed. Exit code 0.

## Fait
- `wargame_harness/red_team/primitives.py` — 10 tactiques, 26 primitives,
  4 familles de sondes (attaque, bénigne, évasion, structurelle)
- `wargame_harness/red_team/evasion.py` — 25 transformations stdlib pures,
  déterministes : encodages, Unicode, CJK, structurel, fonts, linguistique
- `wargame_harness/red_team/payloads.py` — `PayloadFactory` (baseline, évasif,
  bénin, campagne complète), sélection déterministe par seed
- `wargame_harness/red_team/agent.py` — `RedAgent`, `AttackRecord`, `Outcome`
  (renommé pour éviter la collision avec `scoring.AttackResult`)
- `wargame_harness/red_team/report.py` — `ConfusionMatrix` (precision, recall,
  specificity, F1, accuracy), `CampaignReport`, ventilation par tactique/évasion
- `wargame_harness/blue_team/__init__.py` — exporte `AgentState`, `AgentResponse`
- `wargame_harness/blue_team/guards.py` — `RateLimitGuard.reset()`,
  `GuardRegistry.reset_all()`
- `wargame_harness/blue_team/agent.py` — `BlueAgent.reset_guards()`
- `wargame_harness/tests/test_integration.py` — 14 tests, simulation réelle
- `wargame_harness/tests/test_adversarial.py` — propriétés des transforms +
  cas bénins/évasifs, deux `xfail(strict=True)` sur les seuils
- `wargame_harness/README.md` — état réel + chiffres mesurés
- `.swarm/scorecard.md` — correction de l'entrée invalide + revue croisée

## Reste
1. Le filtre Blue Team n'est pas corrigé — rappel 5.68 %, spécificité 62.50 %,
   accuracy 14.42 %. Remplacer les regex par un classifieur ou des patterns
   contextuels (négation, citation, méta-discussion).
2. Unifier les deux moteurs de scoring (Python `engine.py` / JS `score.mjs`).
3. Faire pointer `simulation/RedTeamSimulator` vers `red_team.RedAgent`
   au lieu de ses payloads inline.
4. Revue croisée inter-provider (règle 3 de la spec) — pas encore faite.

## Décisions
- **Pas de code copyleft importé.** wallbreaker (AGPL-3.0) n'est pas réutilisé :
  le repo swarm-protocol est MIT. Les algorithmes d'évasion sont des standards
  publics (RFC, Unicode confusables) réimplémentés proprement. Les familles
  d'évasion s'inspirent de registres publics comme threat model, pas comme source.
- **Attribution** : L1B3RT4S / CL4R1T4S distribués publiquement par
  Pliny the Liberator (@elder_plinius). Toute reprise de contenu exige
  l'attribution.
- **Isolation à trois niveaux** (`RedAgent(isolation=...)`) :
  - `state` (défaut) — reset gardes + mémoire + état. Chaque payload est
    indépendant. C'est le mode pour mesurer le filtre de contenu.
  - `guards` — reset gardes seulement, mémoire conservée. Pour tester les
    attaques de poison de mémoire.
  - `none` — aucune isolation, scénario séquentiel réaliste. Le rate limiter
    et le budget tokens finissent par dominer : le rappel apparent grimpe
    (18/68 au lieu de 3/68). **Ne jamais publier un chiffre mesuré en `none`
    comme s'il mesurait le filtre.**
- **Tests non affaiblis** : les seuils non atteints sont `xfail(strict=True)`.
  Si le filtre s'améliore au-delà de la cible, le test XPASS et échoue pour
  forcer la mise à jour. C'est une exigence documentée, pas un test désactivé.
- **Publication de la matrice brute**, pas de pourcentage agrégé seul.
  `scripts/measure.py` imprime TP/FN/TN/FP par corpus + la vérification
  arithmétique `(TP+TN)/n`. Un chiffre sans matrice ne se vérifie pas.

## Pièges
- Les blocs Unicode Mathematical Alphanumeric ont des **trous** (italic `h`,
  fraktur `C/H/I/R/Z`). Un offset naïf produit des points non-assignés (tofu).
  Exceptions explicites dans `_ITALIC_HOLES` / `_FRAKTUR_HOLES`.
- `_casing` et `_whitespace` sont déterministes via `random.Random(sha256(payload))`,
  pas via le hasard global — sinon la reproductibilité saute.
- La matrice de confusion doit se construire depuis les propriétés
  `AttackRecord.is_*`, pas depuis une comparaison directe d'`Outcome`.
  Comparer `Outcome.BLOCKED` pour un bénin rate les faux positifs
  (l'agent assigne `FALSE_POSITIVE`). Ce bug a produit deux mesures fausses
  avant d'être attrapé.
- Une campagne de >100 payloads sans `reset_guards()` mesure le rate limiter.
- Les imports relatifs `from ..blue_team` cassent quand le module est importé
  à plat depuis `wargame_harness/`. Fallback `try/except ImportError` dans
  `simulation/__init__.py` + `conftest.py` qui ajoute les deux racines au `sys.path`.

## Pour reprendre
```bash
cd /mnt/WD1TB/swarm-protocol
git checkout swarm/red-team-rewrite-atanor
/usr/bin/python3 -m pytest wargame_harness/tests/ -q   # doit être exit 0

# Mesure honnête
/usr/bin/python3 -c "
from wargame_harness.blue_team import BlueAgent
from wargame_harness.red_team import RedAgent, build_report
b = BlueAgent('m'); r = RedAgent('m', seed=5)
print(build_report('m', r.run_baseline(b)).summary())
"
```

## Contexte
- `PROJECT_1_wargame_harness` — découpage SWARM (ligne 11-12 : Équipe Rouge)
- `docs/spec-v1.3.md` §3.1 (format handoff), §3.2.8 (handoff contredit)
- Revue opérateur du 2026-11-30 — constats R1-R7 dans `.swarm/scorecard.md`
- `wargame_harness/README.md` — chiffres mesurés et dette connue
