# Déploiement sur Fly.io et connexion à claude.ai

URL du connecteur : `https://intervals-mcp-jb.fly.dev/mcp`

Si le nom `intervals-mcp-jb` est déjà pris sur Fly, en choisir un autre et le
remplacer partout : `app` et `--auth-issuer` dans `fly.toml`, et l'app OAuth GitHub.

## 1. App OAuth GitHub

GitHub > Settings > Developer settings > OAuth Apps > New OAuth App :

- Homepage URL : `https://intervals-mcp-jb.fly.dev`
- Authorization callback URL : `https://intervals-mcp-jb.fly.dev/oauth/callback`

Noter le Client ID et générer un Client secret.

## 2. Clé Intervals.icu

Intervals.icu > Settings > Developer Settings : relever l'Athlete ID (`i12345`) et
générer une clé API.

## 3. Créer l'app et ses secrets

```sh
fly auth login
fly apps create intervals-mcp-jb
fly secrets import --stage -a intervals-mcp-jb
```

La dernière commande lit l'entrée standard, ce qui garde les valeurs hors de
l'historique du shell. Coller ces lignes, puis Entrée et Ctrl-D :

```
INTERVALS_API_KEY=...
INTERVALS_ATHLETE_ID=i12345
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
JWT_SECRET=...
```

`JWT_SECRET` se génère avec `openssl rand -base64 48 | tr -d '\n'`. Il signe les
sessions : le changer déconnecte tous les clients.

## 4. Déployer

```sh
fly deploy --ha=false
fly scale count 1
curl -i https://intervals-mcp-jb.fly.dev/mcp
```

`--ha=false` évite la seconde machine que Fly crée par défaut. Le `curl` doit
répondre `401` avec un en-tête `WWW-Authenticate`.

### Variante sans ordinateur : GitHub Actions

Remplace les étapes 3 et 4. Dans le dépôt GitHub, Settings > Secrets and
variables > Actions, créer : `FLY_API_TOKEN` (jeton d'organisation Fly, de courte
durée), `INTERVALS_API_KEY`, `INTERVALS_ATHLETE_ID`, `OAUTH_CLIENT_ID` et
`OAUTH_CLIENT_SECRET` (GitHub refuse les noms commençant par `GITHUB_`).
`JWT_SECRET` est généré au premier déploiement et n'existe que sur Fly.

Puis Actions > Deploy to Fly.io > Run workflow. Une fois le déploiement réussi,
supprimer ces secrets de GitHub et révoquer le jeton Fly. Pour redéployer, seul
`FLY_API_TOKEN` est à remettre.

## 5. Ajouter le connecteur dans claude.ai

1. Settings > Connectors > Add custom connector.
2. Nom : `Intervals.icu`. URL : `https://intervals-mcp-jb.fly.dev/mcp`.
3. Laisser vides les champs OAuth Client ID et Secret des réglages avancés :
   Claude s'enregistre lui-même.
4. Connect, puis autoriser l'app sur GitHub avec le compte `jonathanblondiau-hash`.

## Différences avec le projet d'origine

Base : [0xalexb/intervals-icu-mcp](https://github.com/0xalexb/intervals-icu-mcp) v0.2.1.

- Clients OAuth et refresh tokens signés au lieu d'être gardés en mémoire : la
  connexion survit à l'arrêt automatique et aux redéploiements. Contrepartie : la
  détection de réutilisation d'un refresh token repart de zéro à chaque redémarrage.
- MCP sans session serveur (`Stateless`), pour la même raison.
- `--allowed-redirect-uris` : seuls les callbacks de Claude peuvent recevoir un code
  d'autorisation.
- `--allowed-users` et `JWT_SECRET` obligatoires en mode HTTP.
- `GITHUB_CLIENT_ID` lu aussi depuis l'environnement.
- `create_event` / `update_event` : la charge prévue est envoyée dans
  `icu_training_load` (`training_load` n'existe pas dans l'API), la date sous forme
  de date-heure locale, et les catégories annoncées sont celles de l'API (`RACE_A`,
  `RACE_B`, `RACE_C`, pas `RACE`).
