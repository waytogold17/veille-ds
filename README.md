# veille-ds — Agent de veille CVE & Data Security

Module 5 du cours *Gouvernance des données & cybersécurité* (EPITA, M1 Gouvernance Data & Sécurité).

Le système fonctionne comme une boucle agentique : un agent collecte (NVD, CISA KEV, EPSS, CERT-FR), un LLM propose des exigences, des contrôles et des risques, puis **un humain décide** dans un cockpit Streamlit. Chaque décision est persistée en local et dans Notion, et tracée dans un journal d'audit chaîné.

> État : **étape 1 livrée** (provisionnement Notion, client API 2025-09-03, données de démo, tests, CI). Voir la [feuille de route](#feuille-de-route).

## Démarrage rapide

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,app]"

# 1. Voir le schéma prévu, sans réseau ni token
python scripts/setup_notion.py --dry-run

# 2. Créer les 6 bases reliées dans votre Notion, avec les données de démo
cp .env.example .env        # renseigner NOTION_TOKEN et NOTION_PARENT_PAGE_ID
python scripts/setup_notion.py --seed

# 3. Tests (100 % hors-ligne)
pytest
```

### Préparer Notion (une fois, environ 2 minutes)

1. Ouvrez <https://www.notion.so/profile/integrations>, puis **New integration** (type *Internal*). Capacités requises : *Read content*, *Update content*, *Insert content*.
2. Copiez le secret dans `NOTION_TOKEN`.
3. Créez une page vide, par exemple « Veille Data Security ». Dans le menu `•••`, allez dans **Connections** et ajoutez l'intégration.
4. Copiez l'URL de cette page dans `NOTION_PARENT_PAGE_ID`. L'URL complète est acceptée.
5. Lancez `python scripts/setup_notion.py --seed`.

Le script est **idempotent** : on peut le relancer autant de fois que nécessaire. Les bases existantes sont réutilisées, les propriétés manquantes sont ajoutées, les relations ne sont créées qu'une fois, et les lignes de démo sont mises à jour plutôt que dupliquées (upsert par `ID externe`).

**Aucun ID n'est écrit en dur.** La seule entrée est la page parente. Les bases sont retrouvées par leur titre, puis le `data_source_id` de chacune est résolu au démarrage et mis en cache dans `.veille/notion_ids.json` (fichier ignoré par git).

## Modèle de données

Six bases, reliées par sept relations bidirectionnelles (`dual_property`) :

```
Textes     <-> Exigences       Exigences <-> Contrôles     Contrôles <-> Risques
Textes     <-> Risques         Exigences <-> Lots d'action Risques   <-> Jurisprudence
Textes     <-> Jurisprudence
```

| Base | Propriétés clés | Relations |
|---|---|---|
| Textes | Titre, Type (CVE / Cyberattaque / Loi-Avis), Source, Gravité, CVSS, EPSS, KEV, Date, Lien, Résumé | Exigences, Risques, Jurisprudence |
| Exigences | **Libellé** (titre), **Statut validation** (À valider / Validée / Corrigée / Rejetée), **Commentaire relecteur**, Proposé par, Décidé par, Décidé le | Textes, Contrôles, Lots d'action |
| Contrôles | Nom, Catégorie (catalogue fermé), Type, Référentiel (ISO/IEC 27001:2022) | Exigences, Risques |
| Risques | Scénario, Impact, Probabilité, Données concernées | Textes, Contrôles, Jurisprudence |
| Jurisprudence | Décision, Autorité, Montant, Date, Lien | Textes, Risques |
| Lots d'action | Nom, **Responsable**, **Échéance**, **Avancement**, Statut | Exigences |

Toutes les bases ont un `ID externe` (identifiant CVE, référence de texte, etc.) qui sert de clé d'upsert pour l'agent collecteur.

Le schéma est déclaré une seule fois, dans [`src/veille/notion/schema.py`](src/veille/notion/schema.py). Le script de setup, l'encodage des valeurs et la validation des fixtures s'appuient tous sur cette déclaration.

## Écarts corrigés par rapport au code fourni

| Code fourni | Problème | Ici |
|---|---|---|
| `Notion-Version: 2022-06-28` | Depuis 2025-09-03, les lignes vivent dans des *data sources* | Version 2025-09-03, requêtes sur `/v1/data_sources/{id}/query`, pages créées avec un parent `data_source_id`, `data_source_id` résolu au démarrage |
| `Libellé` envoyé en `rich_text` | C'est la propriété **titre** : le PATCH est refusé | Valeurs encodées d'après le **schéma lu en direct** (`live_types`). Un test le vérifie |
| Réponse HTTP ignorée | Le local et Notion divergent sans que personne le voie | `NotionError` systématique. Retry sur 429 (`Retry-After`), 409 et 5xx avec backoff exponentiel, throttle à environ 3 requêtes/s |
| Token saisi dans l'interface | Risque de fuite | Variables d'environnement, `.env` ou `st.secrets`, tous ignorés par git |
| Écriture JSON non atomique | Fichier corrompu en cas d'interruption | Fichier temporaire + `fsync` + `os.replace` |
| Aucun agent | Le sujet demande un agent de veille | Étapes 4 et 5 de la feuille de route |

## Architecture

```
src/veille/
  config.py            settings (env > .env > st.secrets), offline mode
  fixtures.py          demo dataset loader + integrity validation
  notion/
    client.py          REST client pinned to 2025-09-03, retry, throttle, pagination
    schema.py          declarative schema of the 6 bases, value encode/decode
    registry.py        runtime id resolution by title + atomic cache
    setup.py           idempotent provisioning and seeding
scripts/setup_notion.py  CLI: --dry-run, --seed, --parent
fixtures/demo.json       offline demo data (CVE, laws, CNIL/CJEU decisions)
tests/                   fake in-memory Notion API + unit and end-to-end tests
```

Les tests s'exécutent contre un **faux Notion en mémoire** (`tests/fake_notion.py`). Il est volontairement strict là où Notion l'est : version d'API, `initial_data_source`, parent `data_source_id`, type `title`. Il nomme aussi les relations inverses à sa manière, ce qui teste la logique de renommage. La CI n'appelle jamais l'API réelle.

## Données de démo

`fixtures/demo.json` contient 8 textes : 5 CVE (MOVEit, PAN-OS, Citrix Bleed, regreSSHion, xz), une cyberattaque, le RGPD et NIS 2. On y trouve aussi 8 exigences couvrant les 4 statuts, 11 contrôles, 6 risques, 3 décisions (CNIL Dedalus 2022, CNIL Slimpay 2021, CJUE C-340/21) et 4 lots d'action, dont un en retard pour la vue Pilotage.

Les valeurs EPSS sont **illustratives**. CVSS, statut KEV et sanctions sont factuels à la date de rédaction.

## Feuille de route

| Jour | Étape | État |
|---|---|---|
| Mar 1/12 | Repo, `setup_notion.py`, fixtures, client Notion 2025-09-03, tests, CI | fait |
| Mer 2/12 | Store local atomique, journal d'audit chaîné par hash, outbox de synchronisation (retry, détection de conflit par `last_edited_time`) | |
| Jeu 3/12 | Streamlit, 4 vues : Fil de veille, Textes et matrices, Validation humaine, Pilotage et échéances (**minimum du sujet**) | |
| Ven 4/12 | Agent collecteur (NVD 2.0, CISA KEV, EPSS, CERT-FR), scoring, inventaire d'actifs | |
| Sam 5/12 | Agent rédacteur LLM (OpenRouter + repli Ollama), sortie JSON sous schéma, catalogue fermé, garde-fous contre l'injection de prompt | |
| Dim 6/12 | Matrice visuelle, alertes, README final, vidéo de preuve | |

## Commandes

```bash
make test     # pytest
make lint     # ruff check + format --check
make plan     # print the Notion schema plan (no network)
make setup    # create / repair the bases
make seed     # setup + demo data
```
