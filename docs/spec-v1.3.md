# SWARM — Spec v1.3 : Orchestration de code multi-provider sur GitHub

Un protocole universel permettant de brancher plusieurs modèles d'IA frontière (Gemini, Claude, GPT, modèles locaux, etc.) sur un même dépôt GitHub afin de les faire travailler en essaim (*swarm*) avec division du travail et revue croisée. Le transport repose sur les **connecteurs GitHub officiels** des plateformes ou APIs — sans *scraping* et sans partage d'identifiants entre fournisseurs.

> **Principe fondamental :** La valeur du swarm ne réside pas uniquement dans la parallélisation, mais dans la **revue croisée** (*cross-review*). Chaque modèle possède ses propres biais ; lorsqu'un modèle B révise la Pull Request d'un modèle A, les angles morts s'annulent mutuellement. C'est le principe de l'interféromètre appliqué au génie logiciel.

---

## 0. Historique des versions

- **v0** : Prototype ad-hoc basé sur un fichier `HANDOFF.md` pour le relais entre agents.
- **v1** : Formalisation du protocole (architecture, règles de base, format de handoff).
- **v1.1** : Ajout de la classification OPSEC, des preuves de revue (*review evidence*), de l'arbitrage tiers, du *scorecard/failover* et de la gestion des handoffs contredits.
- **v1.2** : Formalisation du modèle *Human-in-the-Loop* (HITL), branches GitHub comme identité des workers, checkpoints décisionnels.
- **v1.3** : Généralisation complète du protocole pour une adaptation à tout type de projet logiciel et d'équipe.

---

## 1. Architecture

```
                    ┌─────────────┐
                    │ DISPATCHER  │  (découpe, assigne, merge)
                    └──────┬──────┘
                           │ GitHub = source de vérité
         ┌─────────────────┼─────────────────┐
         ▼                 ▼                 ▼
   ┌───────────┐     ┌───────────┐     ┌───────────┐
   │ PROVIDER A│     │ PROVIDER B│     │ PROVIDER C│
   │  app + GH │     │  app + GH │     │  app + GH │
   │ connector │     │ connector │     │ connector │
   └───────────┘     └───────────┘     └───────────┘
         │                 │                 │
         └─────────────────┴─────────────────┘
        Connecteurs GitHub officiels / Sessions opérateur
        Opérateur = Human-in-the-Loop (checkpoints clés)
```

- **GitHub** : Source de vérité unique. Gestion des tâches par branches et intégration via Pull Requests (PR). Les branches **sont** les workers (§5.2).
- **Providers (Agents)** : Chaque fournisseur utilise son connecteur GitHub officiel (intégration OAuth/App configurée par l'opérateur). L'environnement d'exécution (sandbox) reste sous la responsabilité du fournisseur ou déporté en CI.
- **Contrainte connecteur** : Les permissions et capacités des applications GitHub varient selon les fournisseurs. Le dispatcher s'adapte **aux capacités** du connecteur sans tenter de les contourner.
- **Dispatcher** : Assigne les tâches selon les forces respectives des modèles (grand contexte, refactorisation stricte, débogage, etc.), surveille l'état du dépôt et prépare les fusions après revue croisée. **Le dispatcher ne code jamais.**

---

## 2. Règles du swarm

1. **Propriété stricte des fichiers (*File ownership*)** : Un agent actif possède la responsabilité exclusive d'un ensemble défini de fichiers pour sa tâche. Aucun autre agent ne modifie ces fichiers sans passer par une PR, ce qui élimine les conflits de fusion en amont.
2. **Une branche par tâche** : Convention `swarm/<task-id>-<provider>`. Aucun commit direct sur la branche principale (`main`). La protection de branche GitHub doit être activée côté serveur.
3. **Revue croisée obligatoire** : Au moins un *autre* fournisseur doit réviser chaque PR avant la fusion. Le réviseur traque les régressions, failles logiques et bugs, pas les préférences stylistiques mineures.
4. **Tests avant fusion et preuves de revue (*Review evidence*)** : Une tâche n'est considérée comme terminée que lorsque les vérifications définies dans le handoff passent. **Le réviseur exécute ou déclenche les vérifications (via CI)** et la PR doit inclure la preuve tangible (lien vers le run CI ou sortie réelle vérifiable). Un diff plausible sans preuve d'exécution ne compte pas, afin de prévenir les sorties hallucinées par les LLM.
5. **Commits atomiques** : Un commit correspond à un changement logique unique avec un message explicite.
6. **Séparation des pouvoirs** : Le dispatcher découpe, assigne, résout les conflits d'ownership et fusionne. Il ne produit pas de code applicatif.
7. **Contexte minimal** : Injecter uniquement les fichiers pertinents pour la tâche, jamais l'intégralité du dépôt. Privilégier les pointeurs (chemins, commits, issues) aux dumps massifs.

### 2.1 OPSEC — Classification avant branchement

Connecter un dépôt à un fournisseur tiers implique de lui exposer le code source (selon les conditions de confidentialité et de télémétrie du fournisseur).

- **Dépôts publics ou non sensibles** : Mode multi-provider cloud autorisé sans restriction.
- **Dépôts confidentiels, propriétaires ou pré-divulgation** : Mode **local uniquement** (modèles hébergés en interne / Ollama / vLLM). Aucun connecteur cloud externe avant autorisation explicite.
- La classification de sécurité est déterminée **avant** d'activer le premier connecteur.

### 2.2 Résolution des conflits de revue

En cas de désaccord persistant entre deux fournisseurs sur une PR, l'arbitrage est confié à un **agent tiers neutre** (jamais le dispatcher). Le modèle arbitre ne doit être ni celui de l'auteur, ni celui du réviseur initial. Le verdict tranche la question, et la PR conserve l'historique des deux avis ainsi que la décision finale.

---

## 3. Protocole de handoff multi-provider

Lorsqu'une tâche change de fournisseur (réassignation, changement de modèle, reprise différée), l'agent sortant rédige un fichier de passation (*handoff*) que l'agent entrant **doit lire en premier**.

### 3.1 Format

Fichier versionné dans le dépôt : `HANDOFF.md` (tâche unique) ou `.swarm/handoffs/<task-id>.md` (tâches parallèles).

```markdown
---
protocol: swarm-handoff/1
task: auth-token-refresh
from: provider-a
to: next
date: 2026-11-30
branch: swarm/auth-token-refresh-provider-a
base_commit: 4f9a2c1e
status: in-progress
---

# HANDOFF — auth-token-refresh

## État
Les tests unitaires d'authentification passent, mais un test d'intégration échoue
en cas de requêtes concurrentes lors du renouvellement du JWT (race condition).

## Fait
- 8b3d10a : ajout du verrou optimiste dans `src/auth/tokenService.ts`
- Ajout du test de concurrence dans `tests/integration/auth_refresh.test.ts`

## Reste
1. Corriger l'invalidation prématurée du refresh token sur la deuxième requête simultanée.
2. Valider que la suite CI complète passe sans régression.

## Décisions
- On ne bascule pas sur un verrou distribué Redis pour l'instant (hors scope).

## Pièges
- Le mock d'horloge dans `auth_refresh.test.ts` est sensible aux délais > 50ms.

## Pour reprendre
git log --oneline -5
npm test -- tests/integration/auth_refresh.test.ts

## Contexte
- Spec : docs/AUTH_FLOW.md
- Issue : #42
```

### 3.2 Règles du protocole

1. **Rédaction obligatoire avant départ** : L'agent sortant documente son état avant de libérer la tâche.
2. **Vérification systématique à l'entrée (*Trust but verify*)** : L'agent entrant lit le handoff et exécute immédiatement la section « Pour reprendre » avant toute modification. Un handoff décrit un état, il ne le prouve pas.
3. **Agnosticisme** : Aucun jargon propre à un fournisseur, aucune référence implicite à une conversation passée. Uniquement des faits, des commits et des commandes reproductibles.
4. **Mode *Append-only*** : On n'efface jamais un historique de handoff ; on ajoute une nouvelle entrée pour préserver la traçabilité des décisions.
5. **Compacité** : ~100 lignes maximum. Utiliser des références (fichiers, commits, issues) plutôt que de coller du code.
6. **Vérifiabilité** : Toute affirmation d'état doit pointer vers un commit, un fichier ou une commande de validation.
7. **Versionnage** : Le champ `protocol: swarm-handoff/1` garantit la compatibilité ascendante.
8. **Handoff contredit** : Si l'agent entrant découvre qu'une affirmation du handoff précédent est fausse ou invérifiable, il **n'édite pas** l'entrée précédente. Il ajoute un bloc `correction:` en tête de tâche et passe le statut à `in-progress — voir correction`. Le dispatcher tranche si le désaccord bloque la suite.

### 3.3 Déclencheurs de handoff

- Fin de session ou changement de fournisseur.
- Tâche bloquée (`status: blocked` + détail du prérequis manquant).
- Ouverture d'une PR (le handoff sert de base à la description de la PR).
- Tâche terminée (`status: done` + procédure de vérification).

### 3.4 Checkpoint humain

Le champ `to:` peut prendre la valeur **`human-checkpoint`** lorsqu'un worker nécessite une décision d'architecture, de produit ou de sécurité. Le dispatcher regroupe les demandes en attente afin d'éviter la saturation de notifications, puis rediffuse la décision validée au worker concerné.

---

## 4. Hors périmètre (volontairement exclu)

- Exécution de code arbitraire hors des sandboxes natifs des fournisseurs ou de la CI configurée.
- Gestion fine de la facturation API (le protocole est agnostique au modèle de coût : abonnements plats ou facturation à l'usage).
- Résolution entièrement automatisée des conflits sémantiques majeurs (escalade obligatoire au dispatcher ou à l'opérateur).

---

## 5. Modèle opérationnel : Human-in-the-Loop (HITL)

### 5.1 Authentification et isolation

L'opérateur s'authentifie individuellement sur chaque plateforme et lie son compte GitHub via les mécanismes officiels (OAuth / GitHub Apps). Aucun secret n'est partagé entre fournisseurs, ce qui simplifie la conformité aux conditions d'utilisation et l'audit des accès.

### 5.2 Les branches comme workers

Aucun registre externe de workers n'est requis : **chaque branche `swarm/<task-id>-<provider>` représente un worker actif** (son identité et son espace de travail). Le dispatcher déduit l'état global du swarm directement depuis l'état GitHub (branches ouvertes, PRs en attente, activité des commits). Une branche inactive au-delà d'un seuil défini ($T_{max}$) est considérée comme bloquée (*stalled*) et déclenche une réassignation.

### 5.3 Checkpoints décisionnels

L'opérateur lance le swarm et le laisse opérer de manière autonome, n'intervenant qu'aux moments critiques :

| Checkpoint | Action de l'opérateur |
|---|---|
| Découpage des tâches | Valide ou ajuste la répartition proposée par le dispatcher |
| PR prête (revue croisée + CI OK) | Approuve et déclenche la fusion finale |
| Conflit d'ownership / blocage | Tranche sur la base du contexte synthétisé par le dispatcher |

**Règle d'or :** Un checkpoint doit toujours être une **décision** de haut niveau, jamais de la micro-gestion. Si l'opérateur doit relire manuellement tout le code pour valider un checkpoint, le processus de revue croisée ou la CI est insuffisant.

---

## 6. Observabilité et résilience (*Failover*)

- **Scorecard par fournisseur** : Journal léger en mode *append-only* (`.swarm/scorecard.md`) recensant les PRs fusionnées, les échecs CI, les hallucinations/fausses sorties détectées et l'efficacité globale. Permet au dispatcher d'optimiser les assignations sur la base de données réelles.
- **Coupe-circuit (*Kill-switch*)** : Un fournisseur défaillant (limites de débit atteintes, panne, erreurs répétées) est **suspendu** temporairement. Ses tâches ouvertes sont réassignées avec handoff obligatoire (§3) jusqu'à son rétablissement.
- **Détection d'inactivité (*Stall detection*)** : Toute branche sans activité au-delà du délai configuré est automatiquement réassignée au fournisseur suivant selon le scorecard.

---

## 7. Feuille de route d'adoption

1. **Classification OPSEC** : Déterminer le niveau de confidentialité du dépôt (public/cloud vs confidentiel/local).
2. **Durcissement GitHub** : Activer la protection de la branche `main` et configurer les workflows CI obligatoires.
3. **Pilote restreint** : Tester le protocole avec 2 fournisseurs sur une fonctionnalité découpée en 2 à 3 tâches indépendantes.
4. **Validation des garde-fous** : Tester volontairement un handoff contredit (§3.2.8) et un `human-checkpoint` (§3.4).
5. **Itération** : Ajuster les règles d'ownership et les délais de détection d'inactivité selon les frictions observées en conditions réelles.