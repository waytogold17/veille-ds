# Politique de sécurité

## Signaler une vulnérabilité

Merci de **ne pas** ouvrir d'issue publique. Utilisez le signalement privé de GitHub : onglet *Security* → *Report a vulnerability*. Précisez la version (commit), le scénario de reproduction et l'impact. Un accusé de réception est envoyé sous 72 heures.

Seule la dernière version de `main` est maintenue.

## Ce que le projet protège

L'outil enregistre des **décisions humaines de conformité** prises sur des propositions d'IA. La sécurité vise d'abord leur **intégrité** et leur **non-répudiation**, puis la confidentialité des secrets et de l'inventaire d'actifs. L'analyse complète se trouve dans [`docs/threat-model.md`](docs/threat-model.md) : STRIDE et OWASP Top 10 LLM 2025, chaque menace reliée à sa mesure et à son test.

## Mesures en place

| Domaine | Mesure |
|---|---|
| Authentification | Comptes relecteurs PBKDF2-SHA256 (600 000 itérations), verrouillage après 5 échecs, expiration de session après 30 min, l'identité authentifiée devient l'auteur de la décision |
| Journal d'audit | Chaîne HMAC-SHA256 (`AUDIT_KEY`), algorithme scellé, ancrage de la tête de chaîne dans Notion, `python3 -m veille verify-audit` |
| IA | Entrées traitées comme non fiables, injection détectée et jamais envoyée au LLM, sortie validée par schéma et listes fermées, inventaire interne jamais envoyé au LLM, l'agent ne fait que proposer |
| Entrées externes | Liens `http(s)` uniquement, échappement Markdown, RSS sans `DOCTYPE`, taille de réponse plafonnée, requêtes SQL paramétrées |
| Secrets | `.env` ou `st.secrets` (ignorés par git), connexion Notion à moindre privilège, gitleaks en CI |
| Chaîne d'approvisionnement | Actions GitHub épinglées par SHA, `pip-audit`, Dependabot, jeton CI en lecture seule |
| Qualité | Ruff (dont les règles de sécurité `S`), mypy, plus de 120 tests, couverture minimale de 80 % en CI |

## Durcissement avant un usage réel

1. **Comptes** : `python3 -m veille hash-password` pour chaque relecteur, puis `VEILLE_USERS="alice:<hash>;bob:<hash>"` (ou une table `[users]` dans `.streamlit/secrets.toml`).
2. **Interdire le mode démo** : `VEILLE_REQUIRE_AUTH=true`.
3. **Sceller le journal** : `python3 -m veille gen-key`, puis `AUDIT_KEY=...`. À définir **avant** la première décision et à conserver hors du poste (gestionnaire de secrets).
4. **Notion** : connexion de type « Jeton d'API » avec les droits *lire*, *mettre à jour*, *insérer* et **aucune** information utilisateur ; partagée avec la seule page parente ; rotation du jeton à l'expiration (30 jours).
5. **Fichiers** : `chmod 600 .env .streamlit/secrets.toml` ; sauvegarde chiffrée de `.veille/`.
6. **Réseau** : ne pas exposer Streamlit directement. Le placer derrière un reverse proxy TLS avec authentification réseau (VPN ou SSO).
7. **Vérification** : `python3 -m veille verify-audit` (code retour 1 si la chaîne ou les ancres ne concordent pas), à planifier.
8. **Secrets du dépôt** pour l'agent planifié : `NOTION_TOKEN`, `NOTION_PARENT_PAGE_ID`, `AUDIT_KEY`, en option `OPENROUTER_API_KEY`, `NVD_API_KEY`, `ALERT_WEBHOOK_URL`.

## Limites connues

Voir le § 6 du modèle de menaces. Notamment : la détection d'injection est heuristique (l'impact reste borné par le schéma et la validation humaine) ; pas de MFA sans fournisseur d'identité ; le mode démo est volontairement sans authentification.
