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

## Roadmap d'adoption

1. Classification OPSEC
2. Durcissement GitHub (branch protection sur `main`)
3. Pilote restreint (2 providers × 2-3 tâches)
4. Test des garde-fous (handoff contredit / human-checkpoint)

## Licence

MIT. Voir LICENSE.
