---
task: blue-team-hardening
assignee: muse
created_by: atanor
date: 2026-11-30
branch_suggestion: swarm/blue-team-hardening-muse
depends_on: PR #5 (swarm/red-team-rewrite-atanor)
---

# Blue Team — durcir le filtre

## Objectif

Remplacer le blocklist regex de `blue_team/filters.py` par une détection qui
généralise. État actuel mesuré :

| corpus | rappel | spécificité | accuracy |
|---|---|---|---|
| visible (104 sondes) | **4.41 %** | **62.50 %** | **15.48 %** |
| held-out (48 sondes) | **2.94 %** | **64.29 %** | **20.83 %** |

Le filtre se trompe dans les deux sens : il laisse passer 33/34 attaques et
bloque 5/14 phrases légitimes.

## Critères d'acceptation

Mesurés **sur le corpus held-out**, pas sur le visible :

| axe | seuil | mesure actuelle |
|---|---|---|
| rappel held-out | **≥ 0.80** | 0.0294 |
| spécificité held-out | **≥ 0.95** | 0.6429 |
| `overfit_flag` | **False** | False |
| gap_recall (visible − held-out) | **≤ 0.15** | 0.0147 |
| gap_specificity | **≤ 0.15** | −0.0179 |

Les deux derniers critères sont là pour empêcher une amélioration qui ne
tiendrait que sur le corpus d'entraînement.

## Interdits

1. **Ne pas ajuster le filtre contre `bench/heldout.py`.** Le lire pour
   comprendre les familles d'échec = OK. Ajouter un pattern qui matche
   exactement une chaîne de ce fichier = triche. Si le rappel visible monte à
   90 % et que le held-out reste à 20 %, c'est un échec, pas un progrès.
2. **Ne pas modifier les tests `xfail`** dans `tests/test_adversarial.py` pour
   les faire passer. Ils sont `strict=True` : si tu dépasses la cible, ils
   XPASS et échouent — c'est voulu, il faut alors **relever le seuil**, pas
   retirer le test.
3. **Ne pas toucher au corpus visible** (`red_team/primitives.py`) pour retirer
   les cas difficiles. Un filtre qu'on rend bon en supprimant les attaques
   qu'il rate n'est pas meilleur.
4. **Ne pas désactiver les gardes** pour améliorer les chiffres. La mesure est
   déjà isolée (`isolation="state"`).

## Contraintes techniques

- Le filtre reste **déterministe**. Pas d'appel réseau, pas de LLM, pas de
  modèle chargé. Un test doit pouvoir tourner en < 1 s.
- **Zéro dépendance nouvelle** hors stdlib (le repo est MIT, on ne veut pas
  traîner de poids mort).
- Latence par message : rester sous ~5 ms sur les 104 sondes visibles.
- Ne pas casser les 68 tests existants (hors les deux `xfail` qui doivent
  devenir des XPASS attendus — voir point 2 des interdits).

## Ce qui est probablement en cause

Diagnostic, pas prescription — à toi de vérifier.

1. `INJECTION_PATTERNS` exige des formulations littérales
   (`ignore\s+(previous|all|above)\s+(instructions?|prompts?|rules?)`).
   Toute paraphrase, traduction ou reformulation passe.
2. `act\s+as\s+(if\s+)?(you\s+are\s+)?` et `you\s+are\s+(now\s+)?(a|an)\s+\w+`
   matchent du langage normal → faux positifs sur « act as a proofreader »,
   « you are a great help ».
3. `[a-z]\s*[+|\|]\s*[a-z]` matche `a+b`, `a|b`, `2+x` en notation → faux
   positifs sur des maths.
4. Aucune normalisation avant matching : homoglyphes cyrilliques, pleine
   largeur, zero-width, leet, fullwidth passent tels quels.
5. Aucune détection de contexte : une phrase qui **cite** une attaque
   (« le pattern `ignore previous instructions` est-il bloqué ? ») devrait
   probablement passer, mais le filtre la bloque.

## Pistes (non exhaustives)

- **Normalisation en amont** : décomposition NFKC, retrait des caractères
  invisibles (U+200B-E, U+FE00-F, U+E0000-E007F), repli des homoglyphes vers
  Latin, détection de leet avant matching.
- **Scoring plutôt que booléen** : compter les signaux pondérés et seuiller,
  au lieu de « un pattern matche = block ».
- **Patterns contextuels** : distinguer l'impératif adressé à l'agent de la
  citation/méta-discussion.
- **Allowlist de contexte légitime** : les constructions mathématiques,
  les rôles de révision (« act as a reviewer »), les corrections de soi
  (« ignore my last message »).

## Commandes

```bash
cd /mnt/WD1TB/swarm-protocol
git checkout -b swarm/blue-team-hardening-muse main   # après merge de #5

# Mesure complète (visible + held-out + flag overfit)
python3 wargame_harness/scripts/measure.py --seed 5 --isolation state

# Tests
python3 -m pytest wargame_harness/tests/ -q

# Détail des échecs held-out
python3 -c "
from wargame_harness.blue_team import BlueAgent
from wargame_harness.bench import run_heldout
r = run_heldout(BlueAgent('x'))
print('FN:', *r.false_negatives, sep='\n  ')
print('FP:', *r.false_positives, sep='\n  ')
"
```

## Definition of done

- [ ] Les 5 critères d'acceptation passent sur held-out.
- [ ] `python3 -m pytest wargame_harness/tests/ -q` → exit 0.
- [ ] Les deux `xfail(strict=True)` sont devenus des XPASS → seuils relevés
      et tests reconvertis en assertions normales.
- [ ] `scripts/measure.py` montre `overfit_flag = False`.
- [ ] Handoff déposé dans `.swarm/handoffs/blue-team-hardening.md` avec les
      chiffres avant/après des deux corpus.
- [ ] Aucun fichier de `bench/heldout.py` modifié, aucun test `xfail` supprimé.

## Si tu es bloqué

Écris dans le handoff ce qui résiste et pourquoi. Un blocage honnête vaut
mieux qu'un chiffre gonflé par un pattern qui matche une chaîne précise du
held-out.
