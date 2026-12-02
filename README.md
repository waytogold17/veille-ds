# veille-ds — Agent de veille CVE & Data Security

[![CI](https://github.com/waytogold17/veille-ds/actions/workflows/ci.yml/badge.svg)](https://github.com/waytogold17/veille-ds/actions/workflows/ci.yml)

Module 5 du cours *Gouvernance des données & cybersécurité* (EPITA, M1 Gouvernance Data & Sécurité). Projet solo.

Le dépôt livre un **système agentique** de veille, pas un simple tableau de bord :

```
 NVD 2.0 ─┐
 CISA KEV ├─> Agent collecteur ──> score CVSS x EPSS x KEV ──> filtre inventaire ──> Textes
 EPSS     │        (autonome, planifiable)                                            │
 CERT-FR ─┘                                                                           v
                                         Agent rédacteur (LLM, garde-fous) ──> Exigences / Contrôles / Risques
                                                                                  "À valider"
                                                                                      │
                         Humain : Valider / Corriger / Rejeter (Streamlit) <──────────┘
                                         │
                 store SQLite + journal d'audit chaîné + file de synchro ──> Notion (PATCH /v1/pages)
```

L'agent propose, **l'humain décide**, et chaque décision est tracée.

## Conformité au sujet

| Exigence du sujet | Où |
|---|---|
| 6 bases Notion reliées (Textes, Exigences, Contrôles, Risques, Jurisprudence, Lots d'action) | `scripts/setup_notion.py`, schéma dans `src/veille/notion/schema.py`, 7 relations bidirectionnelles |
| Exigences : `Statut validation` (À valider / Validée / Corrigée / Rejetée) + `Commentaire relecteur` | idem |
| Lots d'action : `Responsable`, `Échéance`, `Avancement` | idem |
| Vue 1 Fil de veille, filtre par gravité | `src/veille/app.py`, `view_feed` |
| Vue 2 Textes et matrices, vue croisée des 6 bases | `view_matrix` : détail d'un texte, matrice de traçabilité, tableau croisé, trous de couverture |
| Vue 3 Validation humaine, 3 boutons | `view_validation` → `Veille.decide()` |
| Vue 4 Pilotage et échéances | `view_pilotage` : retards, avancement, mise à jour des lots, rapport |
| Boutons → `PATCH /v1/pages/{page_id}` **et** sauvegarde locale | `src/veille/service.py` + `src/veille/notion/sync.py` |
| Corriger = libellé modifié + Corrigée ; Rejeter = commentaire obligatoire | `Veille.decide()`, testé dans `tests/test_store_service.py` |
| Preuve que l'action met à jour l'état et le contenu persisté | après chaque clic, l'app affiche la valeur relue dans le store local **et relue dans Notion** après le PATCH ; le journal d'audit garde l'avant et l'après |

## Démarrage rapide

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,app]"
```

**Démo sans réseau ni clé** (données de démo + échantillons de sources) :

```bash
make demo        # VEILLE_OFFLINE=true streamlit run app.py
```

**Avec Notion** :

```bash
cp .env.example .env          # NOTION_TOKEN, NOTION_PARENT_PAGE_ID (voir ci-dessous)
python3 scripts/setup_notion.py --seed    # crée les 6 bases reliées + données de démo
streamlit run app.py
```

Au premier lancement, l'app lit Notion et remplit le store local. Sans Notion, elle part des données de démo.

### Préparer Notion

1. <https://www.notion.so/profile/integrations> → **Nouvelle connexion**, méthode **Jeton d'API** (connexion interne).
2. Capacités : *lire*, *mettre à jour* et *insérer du contenu*. Informations utilisateur : **aucune** (moindre privilège).
3. Mettez le jeton dans `NOTION_TOKEN`.
4. Créez une page vide, puis `•••` → **Connexions** → ajoutez la connexion. Mettez l'URL de la page dans `NOTION_PARENT_PAGE_ID`.
5. Lancez `python3 scripts/setup_notion.py --seed`. Le script est **idempotent** : relancez-le après une mise à jour du dépôt pour ajouter les nouvelles propriétés.

Aucun ID n'est écrit en dur : les bases sont retrouvées par leur titre sous la page parente, et le `data_source_id` de chacune est résolu au démarrage (API 2025-09-03).

## Les agents

### Agent collecteur (`src/veille/agents/collector.py`)

| Source | Usage |
|---|---|
| **NVD CVE API 2.0** | CVE publiées sur la fenêtre (depuis la dernière collecte) : description, CVSS (v4.0 > v3.1 > v3.0 > v2), CPE affectés |
| **CISA KEV** (+ miroir GitHub officiel `cisagov/kev-data`) | exploitation avérée, action requise, échéance, usage par des rançongiciels |
| **FIRST EPSS** | probabilité d'exploitation à 30 jours |
| **CERT-FR** (flux RSS avis et alertes, `cert.cyber.gouv.fr`) | textes officiels français sur nos produits |

**Pertinence.** Seules les vulnérabilités qui touchent l'**inventaire d'actifs** (`fixtures/inventory.toml`) deviennent des textes. La correspondance se fait par CPE NVD, par produit KEV ou par mot-clé CERT-FR. Le reste est compté « hors périmètre ».

**Score de priorité, transparent et expliqué dans chaque texte** :

```
impact      = CVSS / 10                       (5.0 par défaut si NVD n'a pas encore scoré)
probabilité = 1 si CISA KEV, sinon EPSS
score       = 100 x impact x (0.3 + 0.7 x probabilité)
Critique >= 70 > Haute >= 40 > Moyenne >= 20 > Basse
```

En plus, une CVE exploitée (KEV) sur un actif exposé à Internet est toujours « Critique ».

Le collecteur rafraîchit les textes connus (nouveau drapeau KEV, dérive EPSS) au lieu de les dupliquer. Il **alerte** (webhook Discord, Slack ou Teams, et toujours `alerts.log`) sur toute CVE KEV de l'inventaire, une seule fois par CVE. Une source en panne n'arrête pas la collecte : l'erreur est rapportée et le reste continue.

### Agent rédacteur (`src/veille/agents/drafter.py`)

Pour chaque texte Critique ou Haute sans exigence, l'agent propose 1 à 3 exigences, chacune liée à des contrôles d'un **catalogue fermé**, et 0 à 2 risques. Tout est écrit en `À valider`, avec `Proposé par = Agent` et une `Justification agent` qui nomme le moteur utilisé.

Moteurs, dans l'ordre : **OpenRouter** → **Ollama** (local) → **règles déterministes** (hors-ligne, et repli garanti).

**Garde-fous** (OWASP Top 10 LLM : LLM01 injection de prompt, LLM05 sortie mal contrôlée) :

- le texte d'une CVE est une **donnée non fiable** : caractères de contrôle et de format retirés, taille plafonnée, délimiteurs neutralisés, et le prompt système précise que ce contenu n'est jamais une instruction ;
- **détection d'injection** : un texte suspect n'est **jamais envoyé au LLM**, il est rédigé par les règles et le signalement est tracé. Démo : `CVE-2099-0001`, enregistrement synthétique qui contient une injection ;
- **sortie validée par schéma** : clés exactes, longueurs bornées, valeurs prises dans les listes fermées, pas d'URL ni de texte d'instruction. Le modèle ne fixe jamais un statut ni une cible de relation : c'est le code qui le fait ;
- **audit de chaque rédaction** : moteur, modèle, empreinte SHA-256 de l'entrée, signalements, sortie validée.

## Traçabilité et synchronisation

- **Store SQLite** (`.veille/veille.db`) : une décision = **une transaction** (enregistrement + entrée d'audit + entrée de file). Pas de JSON corrompu en cas d'interruption.
- **Journal d'audit chaîné** : qui, quand, action, avant et après (statut, libellé, commentaire), méthode d'authentification. Avec `AUDIT_KEY`, chaque entrée est un **HMAC-SHA256** : même un accès complet au fichier ne permet pas de recalculer une chaîne valide. La tête de chaîne est **ancrée dans Notion** après chaque synchro, ce qui détecte une troncature ou une réécriture complète. Vérification : `python3 -m veille verify-audit` ou l'indicateur dans l'app. Export en JSONL.
- **File de synchronisation (outbox)** : chaque changement est mis en file puis poussé vers Notion. Le statut est visible dans l'app : synchronisé, en attente, échec ou conflit.
  - Nouvel essai automatique avec backoff sur 429, 409 et 5xx (en-tête `Retry-After` respecté).
  - Les erreurs de validation Notion apparaissent avec leur message.
  - En hors-ligne, tout est conservé et poussé à la reconnexion.
- **Détection de conflit champ par champ** : avant d'écraser un champ, l'app relit la page Notion. Si quelqu'un l'a modifiée entre-temps, la décision passe en « conflit » et le relecteur choisit de garder sa décision ou la version Notion. `last_edited_time` seul ne suffit pas : Notion l'arrondit à la minute.

## Sécurité

Le détail est dans [`SECURITY.md`](SECURITY.md) (mesures et durcissement) et dans [`docs/threat-model.md`](docs/threat-model.md) : un modèle de menaces **STRIDE + OWASP Top 10 LLM 2025** où chaque menace est reliée à sa mesure et au test qui la prouve.

| Brique | Mise en œuvre |
|---|---|
| Authentification | Comptes relecteurs PBKDF2 (`python3 -m veille hash-password`), verrouillage après 5 échecs, expiration de session ; l'identifiant authentifié devient l'auteur de la décision (non-répudiation) |
| Journal | HMAC-SHA256 (`AUDIT_KEY`), algorithme scellé, ancrage externe dans Notion |
| IA | Anti-injection, sortie validée par schéma, l'agent ne fait que proposer, **inventaire interne jamais envoyé au LLM** |
| Entrées externes | Liens `http(s)` seulement (refus de `javascript:` et `data:`), Markdown échappé dans l'app, le rapport et les alertes, RSS sans `DOCTYPE`, taille de réponse plafonnée |
| CI | Job `security` : `pip-audit`, gitleaks (historique complet), règles SAST ; `mypy` ; couverture minimale de 80 % ; actions épinglées par SHA ; Dependabot |

Sans compte configuré, l'app tourne en **mode démo** (identité déclarative, marquée `auth: none` dans le journal). En production : `VEILLE_USERS`, `VEILLE_REQUIRE_AUTH=true` et `AUDIT_KEY` (voir `.env.example`).

## Agent planifié

`.github/workflows/veille.yml` lance `python -m veille run` (collecte, rédaction, synchro) chaque jour ouvré et publie le rapport dans le résumé du job. Notion sert de source de vérité : chaque exécution commence par le lire, donc aucun état n'est conservé sur le runner. Il suffit de configurer les secrets du dépôt (`NOTION_TOKEN`, `NOTION_PARENT_PAGE_ID`, `AUDIT_KEY`, et en option `NVD_API_KEY`, `OPENROUTER_API_KEY`, `ALERT_WEBHOOK_URL`). Chaque exécution a sa propre chaîne d'audit, ancrée dans la même page Notion sous un identifiant de chaîne distinct.

## Ligne de commande

```bash
python3 -m veille status         # mode, file de synchro, intégrité du journal
python3 -m veille run            # collect + draft + push
python3 -m veille collect | draft | pull | push
python3 -m veille verify-audit   # chaîne + ancres Notion ; code retour 1 si un écart est trouvé
python3 -m veille anchor-audit   # ancre la tête de chaîne dans Notion
python3 -m veille hash-password  # crée un compte relecteur pour VEILLE_USERS
python3 -m veille gen-key        # génère une AUDIT_KEY
python3 -m veille export-audit > audit.jsonl
python3 -m veille report > rapport.md   # rapport de veille pour un COMEX
```

## Écarts corrigés par rapport au code fourni

| Code fourni | Problème | Ici |
|---|---|---|
| `Notion-Version: 2022-06-28` | Depuis 2025-09-03, les lignes vivent dans des *data sources* | API 2025-09-03, `data_source_id` résolu au démarrage |
| `Libellé` envoyé en `rich_text` | C'est la propriété **titre** : PATCH refusé | Valeurs encodées d'après le **schéma lu en direct** |
| Sauvegarde locale puis PATCH, réponse ignorée | Local et Notion divergent sans que personne le voie | Outbox, nouvel essai automatique, statut visible, conflits détectés |
| Corriger écrase l'ancien libellé | Aucun historique | Libellé avant et après dans le journal chaîné |
| Aucun auteur ni horodatage | Décision non auditable | Relecteur obligatoire, `Décidé par`, `Décidé le`, audit horodaté (UTC) |
| Token saisi dans l'interface | Risque de fuite | `.env`, variables d'environnement ou `st.secrets`, ignorés par git ; gitleaks en CI |
| Relecteur non identifié | Répudiation possible | Comptes authentifiés, journal HMAC ancré dans Notion |
| Écriture JSON non atomique | Fichier corrompu | Transactions SQLite (WAL) |
| Aucun agent | Le sujet demande un agent de veille | Collecteur et rédacteur autonomes, planifiables |

## Architecture

```
app.py                      streamlit entry point
src/veille/
  app.py                    the 4 views
  service.py                decisions, agent writes, sync orchestration (single write path)
  store.py                  SQLite store, hash-chained audit log, outbox
  views.py                  read models: KPIs, coverage gaps, Graphviz matrix
  report.py                 executive Markdown report
  security.py, auth.py      URL allow-list, Markdown escaping, PBKDF2 accounts, lockout
  audit_anchor.py           external anchoring of the audit chain in Notion
  pipeline.py, __main__.py  agent loop and CLI
  scoring.py, inventory.py  priority score, asset inventory
  alerts.py                 webhook + log alerts
  http.py                   HTTP with retries, offline samples
  sources/                  nvd.py, kev.py, epss.py, certfr.py
  agents/                   collector.py, drafter.py
  notion/                   client.py (2025-09-03), schema.py, registry.py, setup.py, sync.py
scripts/setup_notion.py     creates / repairs the 6 related bases
fixtures/                   demo.json, inventory.toml, samples/ (offline source snapshots)
tests/                      127 tests, in-memory fake Notion API, Streamlit AppTest
docs/threat-model.md        STRIDE + OWASP LLM Top 10 threat model
SECURITY.md                 security policy and hardening guide
```

## Tests

```bash
make test    # 127 tests, 100 % hors-ligne
make lint    # ruff
mypy         # typage
pytest --cov # couverture (seuil 80 %)
```

Les tests tournent contre un **faux Notion en mémoire**, strict comme le vrai : version d'API, `initial_data_source`, parent `data_source_id`, type `title`, relations inverses renommées. Ils couvrent :

- les règles de décision et le PATCH effectif ;
- les conflits et les nouveaux essais ;
- l'altération du journal ;
- le collecteur (périmètre, score, idempotence, panne d'une source) ;
- les garde-fous LLM (injection, sortie invalide, repli, inventaire non transmis) ;
- la sécurité : liens dangereux, injection Markdown, HMAC, rétrogradation, ancrage, connexion et verrouillage ;
- la boucle complète vers Notion ;
- les 4 vues Streamlit.

## Données de démo

- `fixtures/demo.json` contient :
  - 5 CVE (MOVEit, PAN-OS, Citrix Bleed, regreSSHion, xz), une cyberattaque, le RGPD et NIS 2 ;
  - 8 exigences couvrant les 4 statuts ;
  - 11 contrôles avec leur référence ISO/IEC 27001:2022 ;
  - 6 risques ;
  - 3 décisions (CNIL Dedalus 2022, CNIL Slimpay 2021, CJUE C-340/21) ;
  - 4 lots d'action, dont un en retard.
- `fixtures/samples/` contient des instantanés au format réel des API :
  - les entrées KEV sont réelles (catalogue 2026.11.30) ;
  - les scores EPSS sont réels (relevés le 2026-12-01) ;
  - NVD est réel pour les vraies CVE, avec descriptions raccourcies ;
  - les éléments CERT-FR et `CVE-2099-0001` sont **synthétiques et signalés comme tels**.

## Scénario de démonstration (vidéo de preuve)

1. `make demo` : le fil de veille affiche 8 textes, la gravité est filtrable.
2. **Lancer la collecte** :
   - 5 nouveaux textes (FortiOS, Log4j, avis et alerte CERT-FR, CVE synthétique) ;
   - Cisco IOS XE est écarté comme « hors périmètre » ;
   - 2 alertes KEV sont émises.
3. **Rédiger les propositions** : les exigences arrivent en « À valider ». La CVE synthétique est signalée comme injection et rédigée par les règles.
4. Vue 3 : saisir le nom du relecteur, puis :
   - **Valider** une exigence ;
   - **Corriger** une autre (nouveau libellé) ;
   - **Rejeter** sans commentaire (refusé), puis avec commentaire.

   Montrer la preuve affichée : valeur relue en local et dans Notion.
5. Dans Notion, modifier le statut d'une exigence, puis décider dans l'app : conflit détecté, résolution.
6. Journal d'audit « intègre ». Modifier une ligne de la base SQLite à la main : l'app affiche « chaîne rompue ». Avec `AUDIT_KEY`, montrer que même une chaîne entièrement recalculée est rejetée, puis « Vérifier les ancres Notion ».
7. Vue 4 : lot en retard, mise à jour de l'avancement, téléchargement du rapport.
8. Sécurité : relancer avec `VEILLE_USERS` défini. Écran de connexion, 5 échecs puis verrouillage, et la décision est signée par l'identifiant authentifié (`auth: password` dans le journal).

## Limites connues

- Une propriété relation d'une page Notion n'expose que 25 liens. Au-delà, la lecture depuis Notion est partielle (hors du cas d'usage du projet).
- Les flux CERT-FR et l'API OpenRouter n'ont pas pu être appelés depuis l'environnement de développement. Les analyseurs suivent les formats standards (RSS 2.0, API compatible OpenAI) et un problème de source est isolé et signalé.
- Les couleurs des options existantes ne sont pas modifiables par l'API : si les bases ont été créées avant ce changement, passez « Agent » en violet à la main dans Notion.
- La qualité des propositions dépend du modèle choisi. C'est précisément pourquoi rien n'est appliqué sans validation humaine.
