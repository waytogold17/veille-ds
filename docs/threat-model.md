# Modèle de menaces — veille-ds

Méthode : **STRIDE** appliqué aux flux de données, complété par l'**OWASP Top 10 for LLM Applications 2025** pour la partie agentique. Chaque menace est reliée à la mesure qui la traite et au **test automatisé qui le prouve**. Une mesure sans test est signalée comme telle.

Version : 2026-12-02. Revue à chaque nouvelle source, nouveau moteur LLM ou changement d'hébergement.

## 1. Périmètre et actifs à protéger

| Actif | Pourquoi il compte | Propriété visée |
|---|---|---|
| **Décisions humaines** (statut, libellé, commentaire, auteur) | Elles engagent l'organisation : une exigence « Validée » devient une obligation | Intégrité, non-répudiation |
| **Journal d'audit** | Preuve de qui a décidé quoi et quand (supervision humaine, responsabilité) | Intégrité, disponibilité |
| **Bases Notion** (Textes, Exigences, Contrôles, Risques, Jurisprudence, Lots) | Référentiel de conformité partagé | Intégrité |
| **Jeton Notion** | Donne l'écriture sur le référentiel | Confidentialité |
| **`AUDIT_KEY`** | Scelle le journal (HMAC) | Confidentialité |
| **Comptes relecteurs** (hash PBKDF2) | Établissent l'identité des décideurs | Confidentialité, intégrité |
| **Clé OpenRouter** | Coût, usage abusif | Confidentialité |
| **Inventaire d'actifs** | Révèle la surface d'attaque de l'organisation | Confidentialité |
| **Fiabilité de la veille** | Une CVE critique ignorée, c'est un risque non traité | Intégrité, disponibilité |

## 2. Flux de données et frontières de confiance

```
  ╔═════════════ NON FIABLE ══════════════╗
  ║ NVD · CISA KEV · EPSS · flux CERT-FR  ║──(TB1: HTTPS, taille max, XML sans DOCTYPE)──┐
  ╚═══════════════════════════════════════╝                                              v
                                                                         ┌───────────────────────┐
  ╔══ TIERS ══╗  (TB2: prompt délimité, inventaire retiré,                │ Agents collecteur et  │
  ║ OpenRouter║<─────── sortie validée par schéma) ────────────────────── │ rédacteur             │
  ║ / Ollama  ║─────────────────────────────────────────────────────────> │ (processus local)     │
  ╚═══════════╝                                                          └──────────┬────────────┘
                                                                                    │
  ┌──────────────┐  (TB3: login PBKDF2, verrouillage,   ┌───────────────────────┐    │
  │ Relecteur    │────── échappement Markdown) ───────> │ App Streamlit         │<───┘
  │ (navigateur) │                                      │ service.py (écriture  │
  └──────────────┘                                      │ unique)               │
                                                        └──────────┬────────────┘
                                                                   │ transaction unique
                                                        ┌──────────v────────────┐
                                                        │ SQLite : données,     │
                                                        │ journal HMAC, outbox  │
                                                        └──────────┬────────────┘
                                                                   │ (TB4: jeton à moindre
  ╔══ TIERS ════════════════════════════════╗                      │  privilège, API 2025-09-03,
  ║ Notion : 6 bases + page d'ancres d'audit║<─────────────────────┘  conflits détectés)
  ╚═════════════════════════════════════════╝
```

- **TB1** : tout ce qui vient des sources est une donnée non fiable, y compris les textes officiels (un flux peut être compromis ou usurpé).
- **TB2** : le LLM est traité comme un composant non fiable dans les deux sens. Il reçoit des données hostiles et peut produire une sortie hostile.
- **TB3** : l'interface est la seule porte d'entrée des décisions humaines.
- **TB4** : Notion est partagé avec d'autres humains, qui peuvent modifier une page pendant qu'on décide.

## 3. Acteurs de menace

| Acteur | Capacité supposée |
|---|---|
| **A1 Auteur de contenu externe** | Rédige une description de CVE, un avis, ou compromet un flux : injection de prompt, liens piégés, Markdown hostile, XML malveillant |
| **A2 LLM dévoyé ou défaillant** | Produit une sortie hors schéma, des hallucinations ou des consignes recopiées |
| **A3 Utilisateur local malveillant** | Accès en écriture au fichier SQLite, veut réécrire l'histoire des décisions |
| **A4 Relecteur malhonnête** | Veut décider sous l'identité d'un autre, ou nier une décision |
| **A5 Attaquant en ligne** | Force brute sur le login, saturation des sources |
| **A6 Chaîne d'approvisionnement** | Dépendance Python ou action GitHub compromise, secret commité |
| **A7 Collaborateur Notion** | Modifie une page en parallèle, de bonne foi ou non |

## 4. Analyse STRIDE

Statut : **Couvert** = mesure en place et testée ; **Partiel** = mesure en place avec une limite connue (voir § 6) ; **Accepté** = risque résiduel assumé et documenté.

### S — Usurpation d'identité

| ID | Menace | Mesure | Preuve | Statut |
|---|---|---|---|---|
| S1 | A4 décide au nom d'un autre relecteur | Comptes PBKDF2-SHA256 (600 000 itérations) ; l'auteur de la décision est l'identifiant authentifié, plus aucune saisie libre ; `VEILLE_REQUIRE_AUTH` interdit le mode démo | `test_auth.py::test_app_requires_login_and_uses_the_authenticated_identity`, `test_require_auth_without_accounts_blocks_the_app` | Couvert |
| S2 | A5 force brute sur un compte | 5 échecs : verrou de 5 min **stocké côté serveur**, donc un nouvel onglet ne le réinitialise pas ; un utilisateur inconnu prend le même temps qu'un connu ; message d'erreur générique | `test_auth.py::test_lockout_after_repeated_failures` | Couvert |
| S3 | Session laissée ouverte | Expiration après 30 min d'inactivité, déconnexion tracée | Code `app.py::login_gate`, sans test automatisé | Partiel |
| S4 | A1 usurpe une source (faux flux, faux CERT-FR) | HTTPS uniquement, URLs de sources fixées (pas d'URL fournie par l'utilisateur), miroir KEV officiel `cisagov` | Revue de code | Partiel |

### T — Altération

| ID | Menace | Mesure | Preuve | Statut |
|---|---|---|---|---|
| T1 | A3 modifie une entrée du journal | Chaîne de hash, chaque entrée scelle la précédente | `test_store_service.py::test_audit_chain_detects_tampering`, `test_cli.py::test_cli_verify_audit_fails_on_tampering` | Couvert |
| T2 | A3 **réécrit toute la chaîne** (recalcule les hash) | Avec `AUDIT_KEY`, chaque entrée est un **HMAC-SHA256** : impossible à recalculer sans la clé. Sans clé, la limite est démontrée par un test | `test_audit_security.py::test_unkeyed_chain_can_be_forged_by_rewriting_everything`, `test_keyed_chain_resists_full_rewrite` | Couvert (avec clé) |
| T3 | A3 remplace des entrées HMAC par des entrées SHA-256 (attaque par rétrogradation) | L'algorithme est scellé dans l'entrée ; une entrée non signée après une entrée signée est refusée | `test_downgrade_to_unkeyed_entries_is_detected` | Couvert |
| T4 | A3 **tronque** le journal ou le réécrit entièrement, clé comprise | **Ancrage externe** : la tête de chaîne (seq + hash) est copiée dans Notion après chaque synchro ; `verify-audit` compare | `test_anchors_are_written_to_notion_and_detect_rewrites`, `test_anchors_from_another_store_are_ignored` | Couvert |
| T5 | A7 modifie une page Notion pendant qu'on décide : notre PATCH écraserait son travail | Avant d'écraser, l'app relit la page et compare **champ par champ** avec la dernière valeur connue ; en cas d'écart, statut « conflit » et arbitrage humain | `test_concurrent_notion_edit_is_detected_as_conflict`, `test_keep_notion_version_on_conflict` | Couvert |
| T6 | Interruption au milieu d'une décision : état à moitié écrit | Une transaction SQLite unique couvre donnée + journal + outbox | `test_transaction_is_atomic`, `test_store_survives_reopen` | Couvert |
| T7 | A2 le LLM tente de fixer un statut, d'ajouter un contrôle hors catalogue, un lien | Schéma strict, clés exactes, listes fermées ; le statut est **toujours** imposé par le code (« À valider ») | `test_output_validator_rejects_bad_proposals`, `test_llm_proposal_is_written_as_to_validate_with_links` | Couvert |

### R — Répudiation

| ID | Menace | Mesure | Preuve | Statut |
|---|---|---|---|---|
| R1 | A4 nie avoir validé ou rejeté | Identité authentifiée + horodatage UTC + avant/après + méthode d'authentification (`auth: password`) dans le journal scellé | `test_auth.py::test_app_requires_login...` (vérifie `meta.auth == "password"`) | Couvert |
| R2 | Contester une connexion ou une tentative | Succès et échecs de connexion journalisés dans la chaîne | `test_login_success_and_failure_are_audited` | Couvert |
| R3 | Contester ce qu'a proposé l'IA | Chaque rédaction est journalisée : moteur, modèle, empreinte SHA-256 de l'entrée, signalements, sortie validée | `test_llm_proposal_is_written_as_to_validate_with_links` | Couvert |
| R4 | Décision prise en mode démo (sans compte) | Marquée `auth: none` dans le journal et signalée dans l'interface | Revue de code | Accepté (démo uniquement) |

### I — Divulgation d'information

| ID | Menace | Mesure | Preuve | Statut |
|---|---|---|---|---|
| I1 | Fuite du jeton Notion ou des clés | Secrets en variables d'environnement, `.env` ou `st.secrets`, jamais dans l'interface ; ignorés par git ; **gitleaks** en CI sur tout l'historique | `.gitignore`, job `security` | Couvert |
| I2 | Jeton Notion trop puissant | Connexion interne : lire, mettre à jour, insérer ; **aucune** info utilisateur ; accès limité à la page parente ; expiration 30 jours | Procédure README | Couvert (procédural) |
| I3 | **Inventaire interne envoyé au LLM tiers** (OWASP LLM02) | Les segments « Actifs concernés » et « Priorité » sont retirés avant tout appel LLM ; seule la donnée publique de la CVE part | `test_security.py::test_internal_inventory_never_reaches_the_llm_prompt` | Couvert |
| I4 | Pixel de suivi ou lien piégé dans l'interface et le rapport (Markdown injecté par A1) | Échappement Markdown de toute valeur non fiable dans Streamlit, le rapport et les alertes ; liens cassés en texte | `test_markdown_injection_is_neutralised`, `test_report_escapes_untrusted_titles` | Couvert |
| I5 | Mots de passe exposés | Seuls des hash PBKDF2 salés sont stockés ; comparaison à temps constant | `test_password_hashing_roundtrip` | Couvert |
| I6 | Fuite du prompt système (OWASP LLM07) | Le prompt ne contient aucun secret ni aucune donnée interne | Revue de code | Accepté |

### D — Déni de service

| ID | Menace | Mesure | Preuve | Statut |
|---|---|---|---|---|
| D1 | Une source en panne bloque la veille | Chaque source est isolée ; l'erreur est rapportée et la collecte continue | `test_collector_survives_a_broken_source` | Couvert |
| D2 | Limites de débit Notion et NVD | Nouvel essai sur 429/5xx avec `Retry-After`, throttle à environ 3 requêtes/s, pauses NVD | `test_retries_on_429_then_succeeds`, `test_live_http_retries_then_raises` | Couvert |
| D3 | XML piégé (expansion d'entités, XXE) | `DOCTYPE` refusé ; expat ne résout pas les entités externes | `test_rss_with_doctype_is_refused` | Couvert |
| D4 | Réponse géante qui sature la mémoire | Plafond de 64 Mio par réponse | `test_security.py::test_oversized_source_response_is_refused` | Couvert |
| D5 | Coût LLM incontrôlé (OWASP LLM10) | 10 textes maximum par exécution, entrée plafonnée à 2 500 caractères, délais d'attente, repli local puis règles | `test_draft_pending_skips_covered_texts` | Couvert |
| D6 | Notion indisponible pendant une décision | La décision est enregistrée localement et mise en file ; nouvel essai automatique | `test_transient_failure_stays_pending_then_succeeds`, `test_offline_decisions_are_queued` | Couvert |

### E — Élévation de privilèges

| ID | Menace | Mesure | Preuve | Statut |
|---|---|---|---|---|
| E1 | **Injection de prompt** dans une CVE (OWASP LLM01) | Donnée délimitée et nettoyée (caractères de contrôle et de format, délimiteurs neutralisés) ; détection heuristique ; **un texte suspect n'est jamais envoyé au LLM** | `test_injection_is_flagged_and_neutralised`, `test_suspicious_input_never_reaches_the_llm` | Couvert |
| E2 | **Agentivité excessive** (OWASP LLM06) : l'agent valide ou supprime lui-même | L'agent ne peut que **créer** des propositions « À valider » et des liens ; seul `Veille.decide()`, appelé par un humain authentifié, change un statut ; aucune suppression dans le code | `test_llm_proposal_is_written_as_to_validate_with_links` | Couvert |
| E3 | Lien `javascript:` / `data:` exécuté au clic (A1) | Liste blanche `http`/`https` à la collecte, à l'affichage **et** à l'envoi vers Notion ; refus des URLs avec identifiants (`user@host`) | `test_unsafe_urls_are_refused`, `test_unsafe_url_never_reaches_notion`, `test_feed_link_with_dangerous_scheme_is_dropped` | Couvert |
| E4 | Injection SQL | Requêtes paramétrées partout ; les seules chaînes dynamiques sont des noms de colonnes fixés dans le code | Ruff `S608` en CI | Couvert |
| E5 | Dépendance ou action GitHub compromise (A6, OWASP LLM03) | Actions épinglées par **SHA de commit** ; `pip-audit` sur l'arbre de dépendances ; Dependabot ; jeton CI en lecture seule, `persist-credentials: false` | Job `security`, `.github/dependabot.yml` | Couvert |

## 5. Référentiels

| Référentiel | Exigence | Mise en œuvre |
|---|---|---|
| AI Act, art. 14 (contrôle humain) | L'humain peut ne pas suivre la sortie du système | Toute proposition est « À valider » ; Valider, Corriger ou Rejeter, avec commentaire obligatoire pour rejeter |
| AI Act, art. 12 (enregistrement) | Journalisation automatique des événements | Journal HMAC : rédactions IA, décisions, connexions, synchros, conflits |
| ISO/IEC 27001:2022 A.8.15 / A.8.16 | Journalisation, surveillance | Journal scellé et ancré, `verify-audit`, alertes |
| ISO/IEC 27001:2022 A.5.17 / A.8.5 | Informations d'authentification, authentification sécurisée | PBKDF2, verrouillage, expiration de session |
| ISO/IEC 27001:2022 A.8.28 | Codage sécurisé | Ruff (règles S), mypy, tests, revue des frontières de confiance |
| ISO/IEC 27001:2022 A.8.8 | Gestion des vulnérabilités techniques | C'est l'objet même de l'outil, plus `pip-audit` et Dependabot sur l'outil lui-même |
| OWASP LLM Top 10 2025 | LLM01, 02, 03, 05, 06, 07, 10 | Voir E1, I3, E5, T7, E2, I6, D5 |

Le système n'est pas, en l'état, un système à haut risque au sens de l'AI Act. Les articles 12 et 14 servent de **bonnes pratiques de référence**.

## 6. Risques résiduels

| Risque | Pourquoi il reste | Traitement proposé |
|---|---|---|
| Détection d'injection heuristique | Une injection reformulée peut passer le filtre. Le schéma strict, les listes fermées et la validation humaine limitent alors l'impact à une proposition de mauvaise qualité | Accepté ; liste de motifs à enrichir |
| Une seule `AUDIT_KEY` | Qui détient la clé et le fichier peut réécrire. L'ancrage Notion reste alors le garde-fou | Conserver la clé hors du poste (gestionnaire de secrets) ; ancrer souvent |
| Mode démo sans compte | Identité déclarative | Interdit en production avec `VEILLE_REQUIRE_AUTH=true` |
| Pas de MFA | Comptes locaux par mot de passe | Pour un vrai déploiement : OIDC (`st.login`) avec le fournisseur d'identité de l'organisation |
| Streamlit en HTTP local | Pas de TLS natif | Derrière un reverse proxy TLS, jamais exposé directement |
| Contenu Notion modifiable par les collaborateurs | Hors périmètre de l'app | Historique de versions Notion et conflits détectés |
| Une relation de page Notion n'expose que 25 liens | Limite de l'API | Hors du cas d'usage ; pagination à ajouter si besoin |
