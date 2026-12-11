```text
███████╗ ██████╗ ██╗     ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██╔════╝██╔═══██╗██║     ██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
███████╗██║   ██║██║     ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
╚════██║██║▄▄ ██║██║     ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
███████║╚██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
  sqlhound 1.27.0 · differential SQLi detection, no extraction
```

Scanner de détection SQLi en Rust, pensé pour les surfaces modernes et la réduction des faux positifs. Contrairement aux scanners blind classiques centrés sur l'extraction, sqlhound cherche d'abord un **oracle différentiel reproductible**.

> À utiliser uniquement sur des systèmes que vous êtes autorisé à tester. Les cibles non-localhost exigent le flag `--authorized`.

## Idée

Un finding fort exige une paire vrai/faux validée en A/B/A/B :

- la condition vraie reste proche de la baseline ;
- la condition fausse diverge, ou inverse l'ordre des résultats ;
- le comportement se répète ;
- la baseline elle-même est stable.

## Ce que v1.7 détecte

- **Découverte de surface API** (`--api-discovery`, implique `--crawl`) : bundles JS same-origin (plafond 20 scripts, 2 Mo scannés par bundle) et scripts inline minés pour les endpoints `/api/…` (constantes `${API_BASE}`, templates de query, `fetch`/`axios` GET et POST JSON via `JSON.stringify`), documents **OpenAPI JSON** référencés ou aux emplacements standards (`/openapi.json`, `/swagger.json`, `/api/openapi.json`, `/v3/api-docs` ; paramètres query/path, corps JSON/form construits depuis les schémas, `$ref` locaux résolus, DELETE jamais sondé), et **introspection GraphQL** sur les endpoints référencés ou standards (`/graphql`, `/api/graphql`) : un document de requête généré par champ query portant un argument chaîne, sondé en **inline** dans l'AST. Tâches dédupliquées contre le crawl classique, provenance dans chaque finding (`via js-bundle`, `via openapi`, `via graphql-introspection`), compteurs de découverte dans la ligne `mode`
- **Graphe de canaris automatique** (`--canary-graph`, opt-in car il **écrit** des données) : crawl same-origin, plantation d'un marqueur unique `shcanary…` dans chaque champ texte/textarea de formulaire POST découvert (jamais password/file/hidden/CSRF, jamais de GET d'écriture, plafond 20 champs), re-crawl des pages pour construire les arêtes store -> trigger (la page du formulaire est exclue : un ré-écho immédiat n'est pas un signal), puis matrice second-order benign/true/false/error automatique sur chaque arête, canaris distincts par variante et par répétition (`--repeats`), variantes error plantées en dernier et une seule fois car un quote stocké peut empoisonner une page listing partagée. Confirmé (90, ou 100 avec différentiel d'erreur) seulement si benign+true ressortent et false disparaît à chaque répétition ; false qui ressort = traitement littéral, score 0 ; benign absent = inconclusif. Implique `--crawl` mais ne lance pas les sondes classiques ; **multi-identité** : les stores utilisent toujours l'identité de base (`--cookie`/`--header`), et avec `--so-trigger-cookie`/`--so-trigger-header` les pages trigger sont aussi re-crawlées et confirmées sous cette identité alternée (typiquement admin, credentials de base retirés, jamais mélangés). Chaque arête est taguée `as base`/`as trigger` ; une même page trigger au corps identique sous les deux identités n'est confirmée qu'une fois (dédup rapportée), un corps différent garde les deux arêtes
- **Oracle adaptatif** : inférence du contexte SQL (string/numeric/identifier) depuis le nom, la valeur et la sonde quote, contexte inféré sondé en premier, arrêt dès confirmation reproductible, autres contextes sautés, confiance chiffrée et requêtes par paramètre rapportées
- **Crawler** (`--crawl`, algo : [docs/crawler.md](docs/crawler.md)) : file prioritaire same-origin amorcée par l'URL, `robots.txt` et `sitemap.xml` ; templates d'URL (`/products/{id}`) contre l'explosion pagination/catalogue ; score de priorité (paramètres chauds, chemins search/api/admin, pagination dépriorisée) ; paramètres de **path** REST testés (`/products/42`), liens query, formulaires HTML GET/POST dont les `<select>`, déduplication par template+paramètre, endpoints dangereux jamais suivis (logout/delete/remove), champs CSRF préservés mais non testés, password/file/checkbox ignorés
- HTTP et **HTTPS** (rustls, vérification de certificat par défaut)
- Paramètres GET query, **POST form** (`--form-body`) et **POST JSON imbriqué** (`--json-body`)
- JSON récursif : objets et tableaux sondés par chemin (`filter.q`, `options.sort`, `items[0].name`), profondeur et nombre de champs plafonnés
- `--param` accepte le nom, la feuille ou le chemin JSON complet (`--param filter.q`)
- Headers personnalisés répétables via `--header 'Name: value'`
- **Cookies** via `--cookie 'session=…'` (répétable, fusionné avec un éventuel header Cookie importé)
- **Import de requête brute** `--request-file request.http` (style Burp) : méthode, Host, headers, cookies et body réutilisés ; JSON et form détectés via Content-Type, body opaque préservé tel quel pendant les sondes query ; `--scheme` force http/https (défaut : http en localhost, https sinon)
- **GraphQL** via `--graphql-query` + `--graphql-variables` (+ `--graphql-operation-name`) : les variables scalaires, y compris imbriquées (`variables.filter.q`), **et les arguments chaîne inline** du document (`search(q: "books")`, y compris objets/listes imbriqués) sont sondés ; le littéral inline est remplacé en place, le reste du document est préservé. Les définitions de variables et arguments de directives ne sont pas confondus avec des arguments de champ. Une enveloppe GraphQL passée en `--json-body` ou importée via `--request-file` est détectée automatiquement. Les filtres relationnels ORM s'insèrent dans `variables` par défaut
- **Canaris multi-tenant ORM** via `--orm-cross-canary 'customer.email=bob@example.test'` : depuis ta session, filtrer par le canari de l'autre tenant. Confirmé (score 90) seulement si le filtre est interprété, la réponse cross est non vide de façon reproductible et distincte de la baseline ; si le scope tenant tient, score 30. `--tenant-b-cookie` / `--tenant-b-header` ajoutent le contrôle symétrique depuis la seconde identité (les credentials du tenant A sont retirés)
- **Second-order avec canaris** via `--so-store-file` (template contenant `{{payload}}`) et `--so-trigger-file` (template contenant `{{canary}}`) : matrice benign/true/false/error, canari distinct par variante, trigger scopé par canari, `--so-wait-ms` et `--so-poll` pour les jobs async, `--so-trigger-cookie/header` pour une identité admin distincte. Confirmé seulement si le marqueur benign et true reviennent dans le trigger et que le false le fait disparaître, de façon reproductible. Le trigger doit ré-échoer le marqueur (rapport, export, listing)
- Paires booléennes en contexte chaîne et numérique, plus fermetures de contexte (`LIKE '%…%'`, parenthèses, commentaire) quand la sonde quote produit une erreur SQL mais que la paire simple ne confirme pas — le cas Juice Shop search
- **`--deep`** : familles de payloads supplémentaires, opt-in car plus de requêtes — paires OR (baseline qui ne matche rien, oracle inversé), contexte double-quote, erreur conditionnelle `CASE WHEN … 1/0` pour les endpoints aveugles en contenu, évasion WAF par commentaire-espace `/**/AND/**/`, fermetures numériques
- Différentiels d'erreur SQL (signal faible seul)
- Identifiants dynamiques : `sort`, `orderBy`, `groupBy`, `column`, `metric`, `dimension`
- Oracle d'ordre conditionnel sur les paramètres de tri
- Surface de confusion de types via paramètre query/form dupliqué ou clé JSON dupliquée dans son objet parent
- **Sondes ORM leak** avec `--orm-probes` : opérateurs `$eq`/`$ne`, `equals`/`contains`, lookups `__exact`/`__contains`, en JSON (y compris imbriqué), query `q[$eq]=…` et form
- Chaque paire ORM validée vaut 35 points, plafonnée à 70 : un seul dialecte reste « possible », deux dialectes indépendants font un oracle ORM reproductible
- **ORM relationnel** avec `--orm-relation 'customer.email=alice@example.test'` (répétable) : le scanner ne devine ni relation ni valeur, l'opérateur fournit un canari de son propre compte de test ; paires nested `equals`/`$eq`/`contains`, lookups `customer__email__exact/__contains`, brackets `customer[email][$eq]`
- `--orm-relation-root filter` insère les filtres relationnels dans un objet JSON existant au lieu de la racine
- **Clustering de réponses** : tokens volatils masqués (nombres, hex longs, ids) pour la stabilité de baseline ; si la baseline brute est instable mais stable en cluster (timestamps, request-ids, contenu rotatif), les oracles comparent au cluster baseline le plus proche. Baseline stable = tokens bruts, l'oracle d'ordre garde les vrais ids
- **Timing robuste multi-DBMS**, uniquement avec `--allow-timing` : familles MySQL `SLEEP`, PostgreSQL `pg_sleep`, MSSQL `WAITFOR DELAY`, SQLite `LIKE/HEX/RANDOMBLOB` essayées dans l'ordre jusqu'à confirmation ; échantillonnage entrelacé AB/BA, au moins 3 paires, verdict par delta médian ≥ 1s + séparation complète + z-score robuste basé MAD ≥ 4 ; delta sans séparation = signal faible explicite
- **Parallélisme** (`--threads N`, 1–16) : tâches de scan réparties sur N workers, compteur de requêtes partagé (le plafond global tient), findings rendus dans l'ordre des tâches
- **Backoff WAF/rate-limit** : 429, ou 403 avec Retry-After/captcha/rate-limit déclenche un backoff exponentiel (ou `Retry-After`, plafonné 10 s) avant la requête suivante
- **Contrôle junk anti-faux-positif** : un signal d'erreur SQL n'est crédité que si une valeur bénigne mais bizarre (`!!##`) ne produit pas la même erreur ; sinon c'est de la validation générique. Fingerprint DBMS ajouté à l'évidence quand la signature le permet
- **Header/cookie** (`--header-probes`) : User-Agent, Referer, X-Forwarded-For et cookies de l'opérateur comme surfaces d'injection
- **Proxy** (`--proxy`) HTTP/HTTPS/SOCKS5, **login** (`--login-url`/`--login-data`, CSRF récolté, re-login sur 401), **resume** (`--session-file`), **tamper** (`space2comment,randomcase,between,charencode`), **OOB** (`--oob-listen`/`--oob-host`, listener intégré), **SPA** (routes `/products/:id` minées dans les bundles, `--render-cmd` pour navigateur headless externe)
- **Corps multipart et XML** (`--data-multipart`, `--data-xml`)
- **Modèle d'application persistant** (`--app-model FILE`) : pages, formulaires, findings et historique de scores par surface fusionnés entre runs, les pages connues amorcent le crawler ; les noms d'identités sont gardés, jamais les cookies
- **WAF fingerprint adaptatif** (`--waf-probe`) : signatures Cloudflare/ModSecurity/Akamai/Imperva/AWS WAF reconnues, variantes tamper testées une par une et recommandation mesurée (`--tamper …`) plutôt que devinée
- Score, verdict et rapport Markdown

## Ce que v1.8 ne fait pas

- Pas d'extraction de données
- Second-order en contexte chaîne uniquement ; GraphQL inline limité aux arguments chaîne (un argument Int/Float/Boolean/enum ne peut pas porter de payload sans casser le typage), mutations GraphQL jamais sondées par la découverte, introspection désactivée = pas de tâches GraphQL découvertes
- Découverte API : pas d'exécution JavaScript (analyse statique des bundles, heuristiques fetch/axios), OpenAPI JSON uniquement (pas de YAML), endpoints JS sans paramètre query ni corps JSON inférable non sondés
- Graphe de canaris : formulaires HTML POST uniquement (pas de SPA/JS, pas d'API JSON découverte), le trigger doit ré-échoer le marqueur dans une page crawlée same-origin, deux identités maximum (base + trigger), et les enregistrements plantés s'accumulent côté cible (les variantes error peuvent casser une page listing jusqu'à nettoyage)
- `--json-body`, `--form-body` et `--graphql-query` sont mutuellement exclusifs
- Redirections non suivies, pour ne pas fausser l'oracle

## CLI

Sortie pensée pour le terminal et les scripts :

```text
███████╗ ██████╗ ██╗     ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██╔════╝██╔═══██╗██║     ██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
███████╗██║   ██║██║     ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
╚════██║██║▄▄ ██║██║     ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
███████║╚██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
  sqlhound 1.27.0 · differential SQLi detection, no extraction
  target  GET http://127.0.0.1:18080/search
  mode    command=scan tasks=1 repeats=2 delay=150ms orm=off timing=off

[LIKELY] q [query]  ██████████ 100/100  LIKELY injectable (reproducible oracle)
  ├─ baseline stable (status 200, 51 bytes, cluster sim 1.00, raw sim 1.00)
  ├─ boolean/string: true~baseline (min sim 1.00), false diverges (max sim 0.16), 2 A/B repetitions
  └─ boolean/numeric: true~baseline (min sim 1.00), false diverges (max sim 0.16), 2 A/B repetitions

  summary findings=1 likely=1 possible=0 weak=0 clean=0 requests=13 elapsed=2.0s
  result  LIKELY injectable: q [query]
```

- Sévérités colorées `[LIKELY]` / `[POSSIBLE]` / `[WEAK]` / `[CLEAN]`, barre de score, evidence en arbre, résumé final
- Couleurs automatiques sur TTY, respect de `NO_COLOR`, `--color` / `--no-color` pour forcer
- Progression par tâche sur stderr quand c'est un terminal, stdout reste propre
- `--json` pour la sortie machine, `--quiet` pour ne garder que likely/possible + résumé, `--verbose` pour l'evidence des findings clean
- **Sous-commandes** : `scan`, `crawl`, `discover` (alias `api`), `canary` (alias `graph`), `second-order` (alias `so`), `completions <bash|zsh|fish>`, `help [commande]`, `version` ; URL positionnelle, options globales avant ou après la commande, `--flag=value`, alias courts (`-u`, `-H`, `-b`, `-o`, `--depth`, `--max-pages`, `--delay`, `--data-json`, `--gql-query`, `--store`, `--trigger`, `--trigger-cookie`), suggestions « did you mean » sur commande/flag inconnu, aide par commande (`sqlhound help canary`, `sqlhound scan --help`)
- L'ancien mode flags (`sqlhound --url … --crawl/--api-discovery/--canary-graph`) reste supporté tel quel
- `--help` groupé par sections, `--version`
- Codes de sortie : `0` clean, `3` likely injectable, `2` erreur d'usage, `1` erreur runtime

## Exemples

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# GET query
cargo run -- scan 'http://127.0.0.1:18080/search?q=books'
# Crawler + formulaires
cargo run -- crawl http://127.0.0.1:18080/

# Découverte API : bundles JS + OpenAPI + introspection GraphQL
cargo run -- discover http://127.0.0.1:18080/


# POST JSON
cargo run -- scan http://127.0.0.1:18080/api/search \
  --data-json='{"q":"books"}'

# POST JSON sur un tri dynamique
cargo run -- scan http://127.0.0.1:18080/api/invoices \
  --json-body '{"sort":"createdAt"}'

# POST JSON imbriqué, un seul chemin ciblé
cargo run -- scan http://127.0.0.1:18080/api/nested-search \
  --json-body '{"filter":{"q":"books"},"limit":20}' --param filter.q

# POST form
cargo run -- scan http://127.0.0.1:18080/api/search \
  --data-form 'q=books'

# Sondes ORM leak (opérateurs / lookups interprétés par le backend ?)
cargo run -- scan http://127.0.0.1:18080/api/orm-search \
  --json-body '{"q":"books"}' --orm-probes

# ORM relationnel : filtrer via un champ lié non exposé, avec un canari connu
cargo run -- scan http://127.0.0.1:18080/api/orders \
  --json-body '{"status":"paid"}' \
  --orm-relation 'customer.email=alice@example.test'

# Requête brute importée (cookies/session inclus dans le fichier)
cargo run -- scan --request-file examples/private-search.http

# Session via cookie sur une surface authentifiée
cargo run -- scan http://127.0.0.1:18080/api/private-search \
  --json-body '{"q":"books"}' --cookie 'session=lab-session'

# HTTPS avec header d'autorisation (cible autorisée uniquement)
cargo run -- scan https://example.test/api/search \
  --json-body '{"q":"books"}' \
  --header 'Authorization: Bearer <token>' \
  --authorized
```

`--insecure` accepte les certificats invalides ou auto-signés. À réserver au lab local.

```bash
# GraphQL : variables et arguments inline sondés, document préservé
cargo run -- scan http://127.0.0.1:18080/graphql \
  --gql-query 'query($q:String){search(q:$q){id}}' \
  --graphql-variables '{"q":"books"}'

# GraphQL via import de requête brute
cargo run -- scan --request-file examples/graphql-search.http
```

```bash
# Cross-tenant ORM : ton canari + celui de l'autre tenant, contrôle symétrique
cargo run -- scan http://127.0.0.1:18080/api/tenant-orders \
  --json-body '{"status":"paid"}' --cookie 'session=tenant-a' \
  --tenant-b-cookie 'session=tenant-b' \
  --orm-relation 'customer.email=alice@example.test' \
  --orm-cross-canary 'customer.email=bob@example.test'
```

```bash
# Second-order : stockage -> déclenchement, canaris par variante
cargo run -- second-order --store examples/so-store.http \
  --trigger examples/so-trigger.http

# Graphe de canaris automatique : découverte store -> trigger sans templates
# ATTENTION : écrit de vrais enregistrements (marqueurs + variantes) dans les
# formulaires POST découverts ; cibles autorisées uniquement
cargo run -- canary http://127.0.0.1:18080/

# Multi-identité : store en utilisateur, trigger en admin
cargo run -- canary http://127.0.0.1:18080/ \
  -b 'session=user-session' \
  --trigger-cookie 'session=admin-session'
```

## Architecture

Le code est organisé en crate bibliothèque + binaire fin (`src/main.rs` appelle `sqlhound::run()`) : `cli/` (sous-commandes, aide, parsing), `target/` (URLs, paramètres, corps, GraphQL), `scanner/` (transport, sondes classiques, ORM, second-order, graphe de canaris), `discovery/` (crawler, bundles JS, OpenAPI, introspection GraphQL), plus `oracle.rs`, `http.rs`, `report.rs`, `config.rs` et `app.rs`. Tests colocalisés par module. Détail : [docs/architecture.md](docs/architecture.md).

## Lancer le lab local

```bash
python3 lab/lab.py
```

Lab HTTPS auto-signé :

```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/oh-key.pem -out /tmp/oh-cert.pem \
  -days 1 -nodes -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1'
python3 lab/lab.py --port 18443 --cert /tmp/oh-cert.pem --key /tmp/oh-key.pem
```

Puis :

```bash
cargo run -- scan https://127.0.0.1:18443/api/search \
  --json-body '{"q":"books"}' --insecure
```

Résultat attendu sur le lab : `search` et `invoices` produisent un oracle reproductible en GET, POST JSON, JSON imbriqué, POST form et GraphQL ; `orm-search` n'est détecté qu'avec `--orm-probes` ; `orders` n'est détecté qu'avec `--orm-relation` ; `private-search` exige le cookie `session=lab-session` (score 100 avec, 0 sans) ; `tenant-orders` confirme le cross-tenant (score 90, symétrique avec `--tenant-b-cookie`) et `tenant-orders-safe` montre un scope qui tient (score 30) ; le second-order confirme à 100 sur `/admin/report` et reste à 0 sur `/admin/report-safe` ; `dynamic-search` (contenu volatile) confirme à 100 via clustering et le timing `--allow-timing` confirme sur `search`, pas sur `safe` ; `safe`, `orm-safe` et `orders-safe` ne produisent pas de signal. Le graphe de canaris (`--url http://127.0.0.1:18080/ --canary-graph`, lab frais) découvre tout seul l'arête `name [POST /profile -> GET /admin/report-page]` et la confirme à 100 (benign/true présents, false absent, error 500), tandis que l'arête vers `/admin/report-safe-page` reste à 0 (traitement littéral) ; 48 requêtes, exit 3. En multi-identité (`--cookie 'session=user-session' --so-trigger-cookie 'session=admin-session'`, lab frais), l'arête `name [POST /profile -> GET /admin/private-report-page as trigger]` — invisible en base (401) — est découverte et confirmée à 100, les 2 arêtes publiques identiques sous les deux identités sont dédupliquées, soit 3 findings, 2 LIKELY, 1 CLEAN, 71 requêtes à `--delay-ms 1`. Le crawl classique couvre désormais 9 pages et 5 tâches (3 LIKELY, 2 CLEAN dont le champ `name` du profil, 57 requêtes) depuis l'ajout des pages profil/rapports. La découverte API (`--url http://127.0.0.1:18080/ --api-discovery`, lab frais) ajoute 8 tâches aux 5 du crawl : 2 via le bundle JS (`/api/search`, `/api/invoices`), 3 via OpenAPI (`/api/dynamic-search`, `filter.q` sur `/api/nested-search`, `/api/safe` clean) et 3 via l'introspection GraphQL en inline (`search.q`, `invoices.sort`, `safe.q` clean), soit 13 findings, 9 LIKELY, 4 CLEAN, 136 requêtes à `--delay-ms 1`, exit 3. Lab frais recommandé entre scénarios : les enregistrements stockés s'accumulent et une variante error (ou les sondes du crawl classique dans le champ profil) empoisonne `/admin/report-page` pour les runs suivants du même processus.

## Benchmark

`bench/benchmark.py` rejoue 46 scénarios ground-truth contre le lab (lab frais par scénario) et mesure recall, faux positifs et coût en requêtes : **46/46, recall 33/33, 0 faux positif sur 10 surfaces safe, 1571 requêtes**. Résultats internes : [docs/benchmark.md](docs/benchmark.md) ; comparaison externe DVWA/WebGoat/Juice Shop face à sqlmap et Ghauri : [docs/external-benchmark.md](docs/external-benchmark.md).

## Roadmap

1. Benchmark externe : DVWA, WebGoat, Juice Shop et apps par stack, recall/faux positifs/requêtes face à sqlmap et Ghauri, dans le format de `bench/`
2. Intégration possible comme module de probes actives dans RevWeb
