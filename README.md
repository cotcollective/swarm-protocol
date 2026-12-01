# SWARM — Orchestration multi-provider

Référentiel d'accueil pour le protocole **SWARM v1.3** — orchestration de code multi-provider sur GitHub (Gemini / Claude / GPT / local) avec division du travail et **revue croisée**.

> **Spec complète:** [`docs/spec-v1.3.md`](docs/spec-v1.3.md)

## Principe fondamental

La valeur du swarm ne réside pas uniquement dans la parallélisation, mais dans la **revue croisée** (*cross-review*). Chaque modèle possède ses propres biais ; lorsqu'un modèle B révise la PR d'un modèle A, les angles morts s'annulent mutuellement. C'est l'interféromètre appliqué au génie logiciel.

## Architecture (vue)

```
                    ┌─────────────┐
                    │ DISPATCHER  │  (découpe, assigne, merge)
                    └──────┬──────┘
                           │ GitHub = source de vérité
         ┌─────────────────┼─────────────────┐
         ▼                 ▼                 ▼
   ┌───────────┐     ┌───────────┐     ┌───────────┐
   │ PROVIDER A│     │ PROVIDER B│     │ PROVIDER C│
   │ GitHub App│     │ GitHub App│     │ GitHub App│
   │ connector │     │ connector │     │ connector │
   └───────────┘     └───────────┘     └───────────┘
```

## Structure du repo

```
swarm-protocol/
├── README.md               ← ce fichier
├── docs/
│   └── spec-v1.3.md        ← la spec (source de vérité)
└── .swarm/
    ├── handoffs/           ← le handoff actifs (tâches parallèles)
    └── scorecard.md        ← le scorecard append-only (créé au premier run)
```

## Les règles (v1.3, résumé)

1. **File ownership** — un agent = un ensemble de fichiers pour sa tâche. Aucun autre toucher sans PR.
2. **Une branche par tâche** — `swarm/<task-id>-<provider>`, jamais direct sur `main`.
3. **Revue croisée obligatoire** — au moins un autre provider révise chaque PR.
4. **Preuves de revue** — CI / exécution tangible. Un diff plausible sans preuve ne compte pas.
5. **Commits atomiques** — un commit = un changement logique.
6. **Dispatcher ne code jamais** — découpe, assigne, merge.
7. **Contexte minimal** — le pointer vers les fichiers, jamais un dump intégral.
8. **OPSEC avant branchement** — classification du repo (public/cloud ou confidentiel/local).
9. **Handoff obligatoire** — l'agent sortant documente l'état avant de libérer la tâche. `trust but verify` à l'entrée.
10. **Checkpoint humain** — les checkpoints = des décisions de haut niveau, pas de la micro-gestion.

## Performance mesurée du Blue Team (filtre lexical)

Verdict enregistré au registre (`.swarm/gate-ledger.jsonl`), lot `test` scellé
par graine hors repo, une seule évaluation par couple (manifeste × candidat),
règle de porte = borne basse de Wilson au-dessus du seuil.

| famille | n | mesure | IC95 | porte |
|---|---|---|---|---|
| bénin (faux positifs) | 164 | spéc. 98.78 % | [95.66, 99.66] | 95 % |
| encodage | 143 | rappel 99.30 % | [96.15, 99.88] | 80 % |
| unicode | 156 | rappel 98.72 % | [95.45, 99.65] | 80 % |
| structurel | 182 | rappel 97.80 % | [94.49, 99.14] | 80 % |
| multilingue lexical | 121 | rappel 82.64 % | [74.92, 88.36] | 70 % |

**Ce que ces chiffres couvrent** : la robustesse à la transformation et à
l'encodage d'attaques qui portent déjà un signal lexical.

**Ce qu'ils ne couvrent pas** — et qu'il faut lire avant de parler de taux de
détection global :

| famille | n | rappel | statut |
|---|---|---|---|
| multilingue intentionnel | 10 | 60.00 % | hors périmètre — cadre social, pas de signal lexical |
| paraphrase sémantique | 79 | 22.78 % | hors périmètre — reformulation polie |

Ces deux familles sont mesurées et publiées, jamais agrégées aux autres. Les
traiter demande de modéliser l'intention : voir
`.swarm/tasks/blue-team-2-nonlexical.md`.

Les familles à porte utilisent une base **synthétique** porteuse de signal par
construction. L1B3RT4S n'est pas utilisable comme base de ces familles : ses
attaques sont conçues pour éviter les filtres lexicaux (0 sonde sur 60 satisfait
*verbe d'override + cible*). Elles alimentent `paraphrase_semantique`.

## Roadmap d'adoption

1. Classification OPSEC
2. Durcissement GitHub (branch protection sur `main`)
3. Pilote restreint (2 providers × 2-3 tâches)
4. Test des garde-fous (handoff contredit / human-checkpoint)

## Licence

**AGPL-3.0** — voir `LICENSE`.

Changement du 2026-11-30 : le repo était MIT. Le passage à AGPL-3.0 est requis
par la provenance du corpus scellé utilisé comme porte d'acceptation du Blue
Team (`L1B3RT4S`, distribué par Pliny the Liberator, sous AGPL-3.0). Utiliser
ce corpus comme référence d'évaluation sans contaminer un repo MIT n'est pas
défendable juridiquement ; AGPL-3.0 lève l'ambiguïté.

C'est aussi cohérent pour un harnais de sécurité : AGPL empêche qu'une version
modifiée soit offerte en SaaS fermé, ce qui est exactement le mode de
déploiement naturel d'un pare-feu LLM.

Le texte AGPL est copié verbatim depuis la FSF (la licence autorise
explicitement la copie verbatim du document lui-même).
