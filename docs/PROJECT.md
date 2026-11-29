# Clodfa — document complet du projet

*Rédigé le 29 novembre 2026. Projet open source, auto-hébergeable, gratuit.*

---

## 1. La vision en une phrase

**Clodfa est un étage « edge » open source qu'on héberge soi-même, à placer devant n'importe quel serveur web pour le protéger, l'accélérer et réduire ses coûts** — construit comme un ensemble de **modules légers** posés sur un **même cœur**.

En clair : un *Cloudflare qu'on héberge soi-même*, modulaire, gratuit, où l'on n'installe que ce dont on a besoin.

---

## 2. Le nom

« Clodfa » est un nom à part entière, sans lien avec aucune entreprise ni marque.

---

## 3. L'idée centrale : le pipeline « early-exit »

Tout Clodfa repose sur une seule idée, simple et puissante :

> Une requête traverse une **suite d'étapes**. On met les étapes **pas chères** en premier ; dès qu'une étape **tranche**, on **sort** (early-exit) ; on ne sort l'**artillerie lourde** que si les passes légères n'ont rien décidé.

C'est vrai pour un détecteur, pour un pare-feu, pour un cache, pour une régie pub. Donc au lieu d'écrire chaque brique dans son coin, Clodfa fournit **un cœur** qui sait :
- décrire ces étapes et leurs dépendances,
- **mesurer** leur charge,
- **trouver l'ordre le moins cher**,
- et le montrer visuellement.

Chaque fonctionnalité de Clodfa (bouclier, cache, stats, pub…) est alors **un pipeline** construit sur ce cœur.

---

## 4. Le cœur (`core`)

Le moteur réutilisable. C'est lui, l'ex-« optimiseur » — il n'a plus besoin d'un nom séparé : c'est **le moteur de Clodfa**.

### 4.1 Déclaration des étapes
Chaque fonction/étape déclare, en **YAML/JSON** (ou via l'interface web) :
- `requires` : les données / variables / types dont elle a besoin **avant** de tourner ;
- `provides` : ce qu'elle **produit** ;
- `cost` : sa charge mesurée (temps, CPU, mémoire, réseau).

### 4.2 Règle de validité (le point malin)
Validité par **règle locale parent-enfant** : chaque enfant déclare quels parents il accepte, chaque parent quels enfants, avec **cardinalité** (un seul, ou plusieurs). Un lien est **vert** si les deux côtés sont d'accord, **rouge** sinon. Conséquence : le **glisser-déposer ne peut pas créer d'erreur**, et la vérification est **locale donc instantanée** (on ne contrôle que les deux bouts du lien).

À compléter par **deux invariants globaux** :
1. **Présence** — chaque `requires` est réellement produit par quelqu'un **en amont** dans l'ordre choisi (la compatibilité ne suffit pas à garantir que l'entrée existe).
2. **Pas de cycle** — l'ensemble reste un **DAG** (les règles locales, seules, laisseraient passer A→B→A).

### 4.3 Calcul du coût et optimisation
Coût moyen = **somme sur les étapes de** ( `cost` de l'étape × probabilité qu'on l'**atteigne** ). La probabilité vient des **taux de sortie** mesurés (early-exit). L'optimiseur cherche, **parmi les ordres valides seulement**, celui de coût minimal.

### 4.4 Éditeur visuel
Une page web (React + React Flow) : chaque étape est un **bloc coloré selon sa charge** (heatmap). On **réordonne à la souris** ; l'outil affiche aussitôt le **nouveau coût moyen** (avant / après) et les drapeaux vert/rouge.

### 4.5 Cross-langage (projets polyglottes)
Entre deux langages (Rust, Go, PHP, JS, Haskell, front…), pas de mémoire partagée → `requires`/`provides` deviennent des **messages** (API, bus, fichier), avec un **contrat neutre** : **JSON Schema / Protobuf / Avro**. Le `cost` gagne deux postes : **sérialisation + réseau**.
- **OpenTelemetry** trace déjà à travers langages et services → le « voir le chemin » est résolu.
- Il manque juste un **petit SDK par langage** pour déclarer `requires`/`provides`/`cost` dans le format neutre.

---

## 5. Les modules (optionnels, sur le cœur)

On installe seulement ce qu'on veut. Le cœur reste minuscule ; chaque module est indépendant.

### 5.1 `shield` — bouclier anti-DDoS *(produit phare)*
- **Origine** : un petit script Apache anti-DDoS écrit vers **2002** (à retrouver et à relire pour le porter sur Nginx / Caddy / HAProxy).
- **Architecture** : un serveur **intermédiaire (« slave »/scrubbing)** devant le serveur principal. Les adresses **de confiance** (après ~7 jours de bon comportement) vont **directement** au principal ; les **nouvelles / suspectes** passent par l'intermédiaire qui encaisse et trie. Si l'intermédiaire tombe, le principal tient, avec moins de charge.
- **Générateur** : un petit serveur-bouclier **configuré par YAML**, chaque instance parlant un **protocole légèrement différent** → comprendre un bouclier ne suffit pas à les comprendre tous.
- **IPv6** : raisonner par **préfixe /64**, pas par adresse unique (un attaquant en change à chaque paquet).
- **Principes de sécurité (à garder absolument) :**
  - Le bouclier **laisse passer ou jette** (drop / refuse / ralentit). **Jamais** rediriger le trafic vers l'adresse d'un attaquant : les adresses sont souvent falsifiées, on frapperait une machine innocente (PC piraté d'un botnet).
  - Traiter **au plus bas niveau** (pare-feu / noyau), ne pas laisser le flot monter jusqu'à l'application — c'est ce qui rend la défense légère.
  - Confiance **gagnée lentement** (7 jours), **retirée instantanément** au premier abus.
  - Protocole maison = **ralentisseur**, pas un mur : excellent premier filtre, à condition d'avoir le « jette le paquet » derrière.
  - Pour un **site dans un navigateur** : pas de protocole exotique (le navigateur de la victime ne parle que HTTP) → une **petite épreuve légère** au premier contact (calcul JS / preuve de travail), invisible pour les vrais, bloquante pour les robots bêtes.
- **Signaler plutôt que riposter** : collecter les preuves (adresses, horodatage, type de requêtes) et **signaler** à l'**abuse@** de l'hébergeur, à un **CERT**, à AbuseIPDB. Envoi **après ta relecture**, jamais automatique en ton nom.

### 5.2 `static` — cache + livraison de contenu statique *(CDN-léger)*
- Un **reverse-proxy cache** + un **serveur de fichiers statiques** rapide.
- *Honnête* : un **vrai CDN mondial** demande beaucoup de points de présence (POP) ; ici on vise une version légère (cache local + statique), extensible à plusieurs nœuds plus tard.

### 5.3 `stats` — tracking des visiteurs
- **Sans données personnelles, sans cookie** : des compteurs agrégés (visites par jour, pays, région), avec **k-anonymat** (un groupe de moins de 10 s'affiche « <10 »). L'adresse IP sert seulement à déduire le pays/la région, puis elle est **oubliée** — jamais stockée.

### 5.4 `ads` — serveur de publicité rapide
- But : **servir une pub le plus vite possible** → **décision locale/edge**, pas d'aller-retour réseau, pub pré-calculée / mise en cache.
- *Décision à prendre (importante)* : **pub non ciblée** (rapide, respectueuse de la vie privée, compatible avec le module `stats`) **ou** **pub ciblée** (veut des données personnelles → rouvre tout le **RGPD**, alourdit, et casse la cohérence « vie privée » du reste). Recommandation : **non ciblée** par défaut.

### 5.5 `autoscale` — montée en charge
- **Lancer automatiquement plus d'instances** « slave »/bouclier sous charge (colle à l'architecture slave du `shield`).
- *Honnête* : l'auto-scaling réel demande **plusieurs nœuds** et un orchestrateur (conteneurs/VM). Sur un seul petit serveur, le gain est limité ; la version utile commence à **deux machines ou plus**.

---

## 6. Principe de conception (le garde-fou)

- Des trois — **qualité, pas cher, rapide** — on garde **qualité + moins cher**, on **sacrifie la vitesse** (récupérable plus tard : cache, parallélisme, early-exit ; on ne paie l'algo lourd que quand les passes légères n'ont pas tranché).
- **Rester léger et lisible.** L'outil censé faire économiser doit être **cheap à faire tourner**, sinon personne ne l'adopte. D'où la structure **cœur minuscule + modules optionnels** : on prend le moteur sans les modules, ou un module sans les autres.
- **Surcoût dev ponctuel** (~10–40 % pour écrire les déclarations), **économie récurrente** (à chaque requête, pour toujours).

---

## 7. Ce qui existe déjà (pour situer, honnêtement)

- **Edge commercial** : Cloudflare, Fastly, Akamai — puissants mais payants et fermés. Clodfa vise le **libre et l'auto-hébergé**.
- **Serveurs / proxies** : Nginx, HAProxy, Caddy, Varnish (cache). Clodfa peut s'appuyer dessus plutôt que les remplacer.
- **Observabilité** : OpenTelemetry, Jaeger, Grafana, Pyroscope — pour mesurer (le `cost`).
- **Graphes de dépendances typés** : Dagster, Prefect, Airflow ; éditeurs à nœuds : ComfyUI, Node-RED, n8n.
- **La part neuve de Clodfa** : un **cœur de pipeline optimisable** (réordonner-sous-contrainte + coût early-exit) **plus** une **suite de modules edge auto-hébergeables et gratuits**, le bouclier anti-DDoS en tête. Cette combinaison-là n'existe pas en libre.

---

## 8. Décisions à prendre *(historique — résolu : on a commencé par `shield`, pub non ciblée, structure validée ; le vieux script est remplacé par une réécriture d'après ce document)*

1. **Structure : validée** → **un seul dépôt, un cœur, des modules en dossiers** (`core/`, `shield/`, …).
2. **Par quel module commencer ?** Recommandation : `shield` (le cœur historique et la meilleure vitrine).
3. **Pub ciblée ou non ?** Recommandation : **non ciblée** (cohérent avec la vie privée et la vitesse).
4. **Retrouver le vieux script Apache de 2002** et me l'envoyer.

---

## 9. Feuille de route suggérée *(historique — voir la section 14 et la section 20)*

- **Phase 0 — `core` minimal** : format de déclaration (`requires`/`provides`/`cost`), règle vert/rouge, 2 invariants, calcul du coût. Un petit moteur Python + un SDK.
- **Phase 1 — `shield`** : le bouclier anti-DDoS, écrit comme un pipeline Clodfa. La vitrine.
- **Phase 2 — `static`** : cache + statique.
- **Phase 3 — `stats`** : tracking sans données personnelles.
- **Phase 4 — `ads`** : serveur de pub rapide (non ciblé).
- **Phase 5 — `autoscale`** : montée en charge multi-nœuds.
- **Transversal** : l'**éditeur visuel** (drag-and-drop + heatmap) grandit avec le cœur.

---

## 10. Structure proposée du dépôt

```
clodfa/
├── core/          # le moteur de pipeline (déclaration, validité, coût, optimiseur)
├── shield/        # module anti-DDoS
├── static/        # module cache + contenu statique
├── stats/         # module tracking sans données personnelles
├── ads/           # module serveur de pub rapide
├── autoscale/     # module montée en charge
├── search/        # module recherche en temps réel
├── share/         # module entraide entre serveurs
├── dweb/          # options décentralisées
├── admin/         # interface d'administration web
├── bench/         # benchmarks de référence
├── tests/         # tests
├── editor/        # l'éditeur visuel (drag-and-drop + heatmap)
├── sdk/           # petits SDK par langage (déclaration requires/provides/cost)
├── examples/      # exemples de pipelines
├── docs/
├── LICENSE        # MIT
└── README.md
```

---

## 11. En résumé

Clodfa, c'est **un cœur** (optimiser des pipelines early-exit, visuellement) et **des modules edge** (bouclier, cache, stats, pub, scaling) qu'on **héberge soi-même**, en **libre et gratuit**, en gardant tout **léger** pour que les gens l'adoptent. Le fil rouge : **mettre les choses pas chères d'abord, sortir tôt, et ne payer cher que quand il le faut** — pour protéger, accélérer, et faire économiser de l'argent à tout le monde.

---

## 12. Idées de la nuit du 29 novembre 2026

### 12.1 Ce qu'on prend à Nginx, Varnish et Apache
- **Nginx** : boucle d'événements, un worker par cœur, jamais bloquant (epoll). C'est pour ça qu'il bat Apache classique (un processus ou thread par connexion).
- **Varnish** : cache entièrement en mémoire, **grace mode** (servir une page un peu périmée pendant qu'on la rafraîchit en arrière-plan) et **coalescence des requêtes** : mille visiteurs demandent la même page expirée → une seule requête part vers le backend.
- **Apache** : l'écosystème de modules et la facilité pour les débutants. Mais la config par dossier est lue **une fois au démarrage**, pas à chaque requête comme `.htaccess`.

### 12.2 Plus rapide que Nginx : chemin rapide + chemin intelligent
- **Chemin rapide, près du noyau** : **eBPF/XDP** pour jeter les paquets d'attaque dans le pilote réseau, avant même la pile TCP ; **io_uring** pour regrouper les appels système ; **sendfile** (zéro copie) pour les fichiers ; **thread-per-core, shared-nothing** (chaque cœur possède ses connexions, son cache, ses compteurs, aucun verrou).
- **Chemin intelligent, en espace utilisateur** : apprentissage, comparaison de pages, optimisation. Les programmes eBPF sont volontairement limités, et un bug dans le noyau fait tomber toute la machine.
- Le code Python actuel est la **référence et le plan de contrôle** ; le chemin rapide sera en Rust + eBPF.

### 12.3 Répartition du trafic
- **Power of two choices** : on tire deux backends au hasard, on envoie au moins chargé. Simple, presque aussi bon qu'un équilibrage parfait.
- **WebSockets** : une connexion longue, donc une seule décision à l'ouverture → routage collant (sticky) + pub/sub (ex. Redis) pour que les serveurs partagent les messages.

### 12.4 Bouclier signeur (zéro confiance interne)
- Tout passe par le bouclier. Il **signe** chaque requête qu'il laisse passer (empreinte HMAC liée à la config du serveur) ; le cache, la recherche et l'application **refusent** toute requête sans signature valide.
- Même si quelqu'un atteint une partie interne directement, il est refusé.
- Points d'attention : **rotation des clés** de signature, et le bouclier devient le point unique, donc il doit être le composant le plus solide et le plus simple.

### 12.5 Que répondre à une requête bloquée
- **Ne jamais renvoyer le trafic vers d'autres adresses**, même filtré par classe d'IP : les machines d'un botnet sont presque toujours des ordinateurs piratés de gens innocents (ou des adresses falsifiées), et légalement on deviendrait l'attaquant. La détection par classe est excellente ; on la garde, on change seulement la réaction.
- Couper la connexion fait croire à **Google** que le site est hors ligne (mauvais pour le SEO).
- Solution retenue (codée) : une **mini-page 503 + `Retry-After`** de quelques octets. Coût quasi nul, et les moteurs comprennent « occupé temporairement », pas « disparu ». Une page vide en **200** est à éviter : Google pourrait indexer des pages blanches. Option `block_mode: drop` pour couper sans réponse.

### 12.6 Cache en couches
1. **Mémoire du processus** pour les pages les plus chaudes (aucun saut réseau, le plus rapide possible) ;
2. **Redis**, partagé entre serveurs ;
3. l'**application** seulement ensuite.
- Clodfa travaille **avec** le cache existant du site (Redis ou autre), sans le remplacer.

### 12.7 Instantanés HTML sous charge (dégradation gracieuse)
- Clodfa **pré-génère** des instantanés HTML des pages populaires.
- Au-delà d'un seuil (ex. **95 %** de charge), il sert les instantanés au lieu du code dynamique ; retour au dynamique seulement **sous 80 %** (hystérésis, pour ne pas osciller).
- Le propriétaire choisit **par page** : instantané seulement sous charge, ou **toujours**.
- Toujours dynamiques : **connexion, panier, formulaires**, et toute page liée à un utilisateur connecté.

### 12.8 Recherche plein texte intégrée
- Un index **en temps réel** dans le serveur (ex. bibliothèque **Tantivy**), alimenté au fil des pages servies : recherche instantanée sans faire tourner Elasticsearch.

### 12.9 Accélérer les requêtes BDD sans toucher au code (le gros défi)
- Deux approches complémentaires :
  1. **Proxy de base de données** qui parle le protocole de MySQL, PostgreSQL ou Mongo : l'application croit parler à sa base, Clodfa répond aux requêtes répétées depuis le cache, quel que soit le langage. Preuves que ça marche : **ProxySQL** (cache et réécriture MySQL) et **ReadySet**, qui lit le **flux de réplication** de la base pour savoir à l'instant quand une donnée change, ce qui règle l'invalidation.
  2. **Apprentissage par masques d'URL** sans accès à la base : pour un masque comme `/cloud?page=search&q=…`, Clodfa compare beaucoup de réponses. Ce qui ne change jamais = gabarit (menu, mise en page) ; ce qui change avec le mot-clé = résultats de la requête (« extraction de gabarit »). On peut alors mettre en cache et **pré-charger** les résultats probables (préchargement prédictif).
- Garde-fous : sans accès à la base, **TTL courts** (on ne sait pas quand les données changent) ; **ne jamais** mettre en cache une page liée à un utilisateur connecté (un visiteur verrait les données d'un autre) ; ne pré-charger que ce qui est très probable.

### 12.10 Auto-optimisation
- Le serveur apprend du profil du site et du trafic : pages chaudes à pré-générer, durées de cache par page, page suivante probable, limites du bouclier adaptées au rythme normal du site.
- Chaque changement automatique est **journalisé et annulable**. Profilage **agrégé**, jamais par visiteur (RGPD).

### 12.11 Simple pour un débutant
- **Installation en une commande**, **zéro config** avec des défauts sûrs, **préréglages** (« WordPress », « site statique »…), messages d'erreur en langage clair qui disent comment corriger, et un **tableau de bord** pour ceux qui ne veulent pas toucher un fichier. La référence à battre : Caddy.

### 12.12 Les trois grands problèmes à résoudre (après le bouclier, priorité n° 1)
1. **Recherche texte** rapide, quelle que soit la base (MySQL, Mongo…) ;
2. **Vitesse des pages** (importante pour le SEO et pour les clients) ;
3. **Optimisation des requêtes** sans toucher au code qui les fait.

---

## 13. Revue du code et corrections (29 novembre 2026)

| Problème | Correction | Résultat mesuré |
|---|---|---|
| Un enregistrement créé pour chaque nouvelle adresse avant toute vérification (~440 o/source, 10 M sources ≈ 4,4 Go) | Un client inconnu ne coûte rien ; enregistrement seulement après une vérification réussie ou un abus ; toutes les tables plafonnées (LRU) | 0 enregistrement de confiance après 200 000 sources d'attaque |
| Adresse IP analysée 4 fois par requête (~70 % du CPU) | Analysée une seule fois, avec cache | 3,57 → 0,21 µs par analyse |
| Bug : les avertissements n'expiraient jamais | Fenêtre glissante (`strike_window`) | Un vrai visiteur n'est plus banni à des semaines d'écart |
| Éviction du limiteur : tri d'un million d'entrées en une requête | LRU en O(1) | Plus de pic de latence |
| Un puzzle résolu débloquait toute une IP (bureau, opérateur mobile), pour toujours | Cookie de passage signé, par navigateur, qui expire (24 h) | — |
| Requête bloquée = connexion coupée | Mini-page 503 + `Retry-After` par défaut | SEO protégé |

Trafic normal : **132 000 → 873 000 décisions/s** par cœur (environ 7×). Pendant une inondation de nouvelles sources : 7 500 → 17 000/s ; la limite restante est Python lui-même, d'où le chemin rapide en Rust + eBPF.

---

## 14. Feuille de route mise à jour *(remplacée par `docs/ROADMAP.md`, avec gel des fonctionnalités jusqu'à la v1.0)*

- **Fait** : `core` (Phase 0), cœur du `shield` (confiance, limiteur, puzzle, cookie de passage, preuves, mini-page 503), note de recherche `dweb`, conception de `share`.
- **Ensuite** : générateur de config Nginx/HAProxy pour protéger un vrai serveur ; bouclier signeur.
- **Puis** : cache en couches + coalescence + grace mode ; instantanés sous charge ; recherche intégrée.
- **Plus tard** : proxy BDD et apprentissage par masques d'URL ; auto-optimisation ; chemin rapide Rust + eBPF/XDP ; installeur en une commande.

---

## 15. Suite de la nuit : recherche en temps réel et apprentissage des pages

### 15.1 Livraison statique qui apprend toute seule
- Le serveur observe quels fichiers et quelles pages sont les plus demandés, garde les plus chauds en mémoire, et ajuste avec le temps la façon la plus rapide de les servir (pages, statique, et publicités).
- Lien avec `autoscale` et `share` : quand la charge monte, les fichiers chauds peuvent être poussés vers d'autres nœuds.

### 15.2 Indexeur en temps réel (leçon de Sphinx)
- Avec Sphinx, il fallait **reconstruire les index** régulièrement : lourd, et les données restaient périmées jusqu'à la fin. Aujourd'hui on fait de l'**indexation incrémentale** : seul le document modifié est mis à jour, il devient cherchable en quelques millisecondes (Tantivy, Meilisearch le font).
- **Chaque installation a son propre index**, privé, construit uniquement à partir des données de ce site. Rien n'est partagé entre sites : rapide, conforme RGPD, aucune fuite d'un site vers un autre.
- **Sources configurables** : une table de base de données (avec les colonnes à indexer), un dossier de fichiers, ou les pages servies elles-mêmes.
- **Comment Clodfa apprend qu'une donnée a changé** (au choix du propriétaire, du meilleur au plus simple) :
  1. le **flux de changements** de la base (réplication MySQL, logical replication PostgreSQL, change streams MongoDB) : mise à jour instantanée ;
  2. un **ping** léger envoyé par l'application à chaque enregistrement ;
  3. une **vérification périodique** (« quoi de plus récent depuis la dernière fois ? ») : marche partout.

Exemple de config :

```yaml
search:
  sources:
    - type: mysql
      table: articles
      fields: [title, body]
      id: id
      changes: replication   # replication | ping | poll
    - type: files
      path: /var/www/docs
      changes: poll
      every: 30s
```

### 15.3 Apprendre la forme des pages par différence (empreintes HTML)
- Clodfa compare dans le temps les pages rendues d'un même masque d'URL. Ce qui ne change jamais = **squelette** (menu, pied de page, blocs de mise en page) ; ce qui change = **contenu réel**, issu des requêtes.
- Les **empreintes HTML** (structure, `div`, classes) indiquent quels blocs sont statiques et lesquels sont dynamiques, même sur un site à page unique (parallaxe) sans masque d'URL clair.
- Le squelette peut être mis en cache longtemps (ex. 30 jours) ; seules les zones dynamiques sont indexées et revérifiées.
- **Piège à éviter** : un bloc peut changer pour d'autres raisons qu'une requête : **langue** (même bloc, texte différent par langue), rafraîchissement d'un cache, publicité, date. Donc l'empreinte est calculée **par URL et par langue**, et un bloc n'est considéré « dynamique de requête » que si son changement suit les paramètres de l'URL.
- À partir de ces motifs, Clodfa peut deviner quelle requête alimente la page, sans toucher au code.

### 15.4 Corriger une mauvaise configuration
- Le propriétaire ne fera souvent pas la meilleure config. Le serveur observe le trafic réel et **propose ou applique** de meilleurs réglages (durées de cache, pages à pré-générer, zones à indexer), toujours **journalisés et annulables**, jamais sur les pages liées à un utilisateur connecté.

---

## 16. Continuer le projet

Le dépôt contient `CLAUDE.md`, un fichier de reprise : une session Claude Code (sur un serveur ou dans Termux) le lit en premier, puis ce document, puis le code. Lire **ce document avant le code**, pour avoir toute la vision avant de toucher à quoi que ce soit.

---

## 17. Interface d'administration web (`admin`)

Le cœur fournit une **interface web d'administration**, pour configurer et surveiller Clodfa sans toucher un fichier.

**Ce qu'on y voit et fait :**
- **Tableau de bord en direct** : requêtes par seconde, décisions du bouclier (direct, filtrage, puzzle, bloqué), charge, taux de réussite du cache.
- **Bouclier** : principaux attaquants, bannissements en cours (débannir en un clic), listes blanche et noire, **brouillons de signalement d'abus** à relire puis envoyer.
- **Cache et instantanés** : choisir par page « instantané sous charge » ou « toujours », vider le cache, voir les seuils (95 % / 80 %).
- **Recherche** : sources indexées (table, dossier, pages), état de l'index, test de recherche.
- **Auto-optimisation** : journal de chaque changement automatique, avec bouton **annuler**.
- **Préréglages** (WordPress, site statique…) et **éditeur visuel** des pipelines (le module `editor` vit ici).
- **Modules** : activer ou désactiver `static`, `search`, `stats`, `share`, `dweb`…

**Sécurité (l'interface est une cible) :**
- Écoute par défaut **uniquement en local** (`127.0.0.1`) ; accès distant via tunnel SSH ou derrière le bouclier, sur demande explicite.
- Connexion obligatoire, **double authentification**, sessions courtes, journal des actions des administrateurs.
- L'interface passe elle-même par le bouclier (limitation, puzzle) et ne parle au cœur que par une API signée.
- Toute modification de config est validée (règles vert/rouge) avant d'être appliquée, et peut être annulée.

**Profileur visuel du pipeline (glisser-déposer + carte de chaleur)** : toutes les fonctions qui servent une requête sont affichées **sous les yeux**, dans une seule vue, chacune colorée selon sa charge mesurée (vert = pas cher, rouge = cher) avec son temps et son taux de sortie. On **réordonne à la souris** ; l'outil recalcule aussitôt le coût moyen (avant / après) et marque en rouge tout ordre invalide (une donnée requise pas encore produite, ou une règle de sécurité violée). Les blocs dont l'ordre est imposé (on ne peut pas servir le HTML avant la requête qui le remplit) apparaissent **verrouillés** ; seuls les blocs indépendants se déplacent librement. Le cœur propose l'ordre optimal automatiquement ; l'humain voit pourquoi et peut le corriger. Prototype : `editor/prototype.html`.

**Technique** : une petite page web (React + React Flow pour l'éditeur) servie par Clodfa, au-dessus d'une API d'administration locale ; la même API sert à l'outil en ligne de commande.

---

## 18. Décisions techniques : langage, paquets, plugins, migration

### 18.1 Le cœur sera écrit en Rust
- Le code Python actuel reste le **modèle de référence** (tests, prototypage des règles) ; le serveur réel sera en **Rust**.
- Pourquoi : des performances proches du C, avec la **sûreté mémoire** en plus. Pour un bouclier exposé aux attaquants, éviter les bugs mémoire (dépassements de tampon, use-after-free) qu'ils exploitent compte plus qu'un léger écart de vitesse.
- Briques visées : **eBPF/XDP** pour le premier filtre, **io_uring**, un thread par cœur sans partage.
- Méthode : porter module par module, en gardant les tests Python comme **spécification** (mêmes entrées, mêmes décisions).

### 18.2 Paquets d'installation
- **Debian / Ubuntu** : paquet `.deb` et dépôt apt → `apt install clodfa`.
- **CentOS / RHEL / Rocky / Alma / Fedora** : paquet `.rpm` et dépôt yum/dnf → `dnf install clodfa`.
- Plus un **script d'installation en une commande** et une **image Docker**.
- Service **systemd** prêt, config par défaut sûre, mises à jour par le gestionnaire de paquets.
- **Installer seulement ce dont on a besoin** : un paquet de base minuscule (`clodfa-core` + `clodfa-shield`) et un paquet par module (`clodfa-cache`, `clodfa-search`, `clodfa-admin`…), ou des options à l'installation : `install.sh --with shield,cache` ; `--minimal` pour le bouclier seul. Côté Rust, chaque module est une *feature* Cargo : ce qui n'est pas choisi n'est **même pas compilé**, donc ni poids, ni mémoire, ni surface d'attaque en plus. On peut ajouter un module plus tard (`apt install clodfa-search`) sans réinstaller.

### 18.3 Plugins dans n'importe quel langage
- Le cœur reste rapide et sûr en Rust, mais chacun peut écrire ses **modules personnalisés** dans le langage de son choix.
- Deux voies :
  1. **WebAssembly** : le plugin (Rust, Go, C, AssemblyScript, Python compilé…) tourne dans un **bac à sable** chargé par le serveur. C'est l'approche d'Envoy (proxy-wasm). Rapide et isolé : un plugin bogué ne fait pas tomber le serveur.
  2. **Crochet externe** : Clodfa demande une décision à un petit service local (HTTP ou socket Unix), écrit dans n'importe quel langage. Plus simple, un peu plus lent.
- Chaque plugin est une **étape du pipeline** : il déclare `requires` / `provides` / `cost` comme les autres, donc l'optimiseur sait où le placer.

### 18.4 Traducteur de configuration (migration en une commande)
- Clodfa lit la config existante d'**Nginx**, **Apache** (y compris `.htaccess`), **Varnish** (VCL) et **HAProxy**, et la convertit automatiquement : `clodfa import /etc/nginx`.
- Ce qui ne peut pas être converti est **listé clairement** avec une explication, jamais ignoré en silence.
- Mode **essai** d'abord : Clodfa montre la config traduite et peut tourner à côté de l'ancien serveur pour comparer les réponses avant de basculer.
- C'est le plus gros frein au changement de serveur web (la peur de tout réécrire) : le supprimer est la meilleure arme d'adoption.

---

## 19. Défense par cible mouvante : chaque installation est différente à l'intérieur

### 19.1 L'idée
Avec Nginx ou Apache, tous les serveurs du monde font tourner le même code, de la même façon. Un attaquant qui trouve une faille sur l'un l'utilise sur des millions d'autres. Avec Clodfa, **chaque installation génère sa propre empreinte interne** : le comportement vu par le visiteur est identique et correct partout, mais **l'intérieur diffère d'un serveur à l'autre**. Une attaque mise au point contre un serveur ne marche pas telle quelle sur le suivant : l'attaquant doit repartir de zéro à chaque fois. C'est ce qu'on appelle la *moving target defense* (diversité par randomisation).

### 19.2 Ce qui change d'une installation à l'autre
À l'installation, Clodfa tire une **graine secrète** (seed) propre au serveur. Elle détermine :
- **Les secrets** : clés HMAC du bouclier signeur, des puzzles et des cookies de passage. *(Aujourd'hui, le code tire une clé aléatoire par processus, non sauvegardée ; il faut une clé par installation, persistante et partagée entre workers, dérivée de la graine.)*
- **Le protocole interne** entre le bouclier et les modules (cache, recherche, application) : noms des en-têtes internes, format et place de l'empreinte de signature, ordre des champs. C'était déjà dans l'idée d'origine : chaque bouclier parle un protocole légèrement différent.
- **Les formats visibles mais neutres** : nom du cookie de passage, format du jeton de puzzle, chemins internes.
- **L'ordre des étapes indépendantes** du pipeline : quand plusieurs ordres ont le même coût (ou presque), l'optimiseur en choisit un selon la graine.
- **La disposition mémoire** : ASLR, allocateur à placement aléatoire, et à terme une **diversité à la compilation** (paquets construits avec des graines différentes, disposition des structures randomisée).

### 19.3 Règles à respecter
- **Seulement l'intérieur** : réponses HTTP, en-têtes publics et comportement restent identiques et corrects pour chaque visiteur. La randomisation ne doit jamais devenir un bug.
- **Reproductible** : la graine est stockée (protégée) ; avec elle, l'administrateur ou un développeur peut reproduire exactement le comportement d'un serveur pour déboguer.
- **Testée** : la suite de tests tourne avec de nombreuses graines différentes et doit donner les mêmes décisions à chaque fois.
- **Un ralentisseur, pas un mur** : la diversité augmente fortement le coût d'une attaque, mais ne remplace pas un code correct, des mises à jour et la sûreté mémoire de Rust. On fait les deux.
- **Rotation** : la graine peut être changée (par exemple à chaque mise à jour) sans interruption.

### 19.4 Avis de la revue (à trancher)
La revue d'architecture juge que les **secrets par installation** (dérivés de la graine) et le durcissement de la compilation ont une vraie valeur, mais que randomiser les noms d'en-têtes et l'ordre des champs du protocole interne apporte peu de sécurité pour un coût élevé (débogage, plusieurs serveurs). La diversité à la compilation entre aussi en conflit avec des paquets apt/rpm identiques pour tous. Elle ne protège pas non plus contre les failles de logique. Proposition : garder les secrets par installation et le durcissement ; garder la randomisation du protocole comme option expérimentale, désactivée par défaut, jusqu'à preuve de son intérêt.

---

## 20. Prochaine étape : une preuve de concept avant l'architecture complète

Une architecture peut sembler parfaite sur le papier et échouer en pratique. On commence donc par **prouver la partie la plus risquée**, celle qui n'a jamais été faite ainsi : le **moteur d'apprentissage des pages** (section 15.3).

Preuve de concept visée :
1. Servir un petit site de test dynamique (avec une page de recherche `?q=…`, plusieurs langues, un bloc mis en cache longtemps).
2. Faire passer beaucoup de requêtes et **séparer automatiquement** squelette et zones dynamiques, par URL et par langue.
3. Mesurer : la part de la page correctement classée, et le gain de vitesse en servant le squelette depuis le cache.

Si ça marche, on fige les interfaces entre modules (bouclier, cache, recherche, plugins) et on ouvre le travail aux contributeurs. Sinon, on l'apprend maintenant, avant d'avoir construit tout le reste.

---

## 21. Revue indépendante (29 novembre 2026)

Trois relectures séparées, sur trois modèles différents : architecture et sécurité, exactitude du code, cohérence de la documentation.

### 21.1 Corrigé tout de suite
- **Puzzle facultatif** : `is_browser=False` évitait le puzzle et lançait l'horloge de confiance. Désormais les clients non-navigateurs ne gagnent **jamais** la confiance ; ils passent toujours par le filtrage et la limite de débit.
- **Une seule page lourde bannissait un vrai visiteur** (60 ressources = plusieurs avertissements). Maintenant : **un avertissement par rafale** (`strike_cooldown`, 10 s).
- **Confiance trop facile** (une requête le jour 1 et une le jour 7). Il faut maintenant une activité sur **au moins 3 jours distincts** en plus des 7 jours.
- **Un bannissement pouvait être évincé** par un afflux de nouvelles adresses : un client banni est maintenant rafraîchi à chaque tentative ; durée de bannissement plafonnée (plus de dépassement numérique).
- **Plantage sur un cookie ou un jeton contenant des caractères non-ASCII** (une simple requête pouvait faire une erreur 500) ; jetons non canoniques (`0012…`) réutilisables ; table anti-rejeu sans plafond. Tout est corrigé et testé.
- **Brouillons de signalement injectables** : un chemin contenant un retour à la ligne pouvait ajouter de fausses lignes ; méthode HTTP non tronquée. Corrigé (nettoyage + troncature).
- **Adresse invalide** (`1.2.3.4:80`, vide…) : faisait planter ; maintenant bloquée proprement.
- **Horloge** : le limiteur utilise une horloge monotone ; réglages `NaN`/infinis refusés.
- **Optimiseur** : faux cycle détecté quand plusieurs étapes produisent la même donnée (corrigé) ; l'exemple déclare maintenant que `trusted_fast_path` passe **après** la limite de débit (sinon l'optimiseur rendait les clients de confiance illimités).
- Validation des fichiers de pipeline, erreurs lisibles dans l'outil en ligne de commande, script de benchmark ajouté (`bench/bench.py`). **49 tests**.

### 21.2 Questions de conception ouvertes (à trancher)
1. **Portée** : un seul serveur ne peut pas absorber une attaque qui sature sa connexion. Clodfa protège la couche applicative et les petites attaques réseau ; il faut le dire (fait dans le README) et garder le serveur d'origine **fermé à tout sauf Clodfa**.
2. **IPv6** : regrouper par /64 ne suffit pas (un attaquant avec un /48 a 65 536 blocs). Prévoir des compteurs hiérarchiques (/64, /56, /48, opérateur) et un budget global de nouveaux clients sous charge.
3. **Robots d'indexation** : vérifier Googlebot & co par DNS inverse ou plages publiées, pour ne jamais les bloquer ni leur faire confiance par erreur. Une 503 prolongée plusieurs jours finit aussi par désindexer : la mini-page 503 est une protection de courte durée.
4. **Attaques avant `decide()`** : flots de poignées TLS, slowloris, HTTP/2 « rapid reset », nombre de connexions : à traiter dans le serveur Rust.
5. **État persistant** : confiance, bannissements et clé secrète sont en mémoire ; un redémarrage les perd, et plusieurs workers ont des clés différentes. Il faut une clé partagée et un état persistant.
6. **Bouclier signeur** : faire « refuser les requêtes non signées » par l'application contredit « sans toucher au code ». Préférer d'abord un socket Unix / boucle locale / mTLS ; si HMAC : retirer les en-têtes de signature entrants, signer méthode + hôte + chemin + horodatage, identifiants de clé et double clé pendant la rotation.
7. **Apprentissage des pages (§15.3)** : l'application rend la page entière, donc mettre le « squelette » en cache ne fait rien gagner sans fragments (ESI) ; des zones qui semblent statiques (jetons CSRF, nonces CSP, prix) seraient servies périmées ou à d'autres. La preuve de concept (§20) doit **battre un simple cache par URL**, et le cache reste **interdit par défaut** pour toute requête avec cookie/authentification.
8. **Proxy de base de données** : un processus exposé à Internet avec le droit de lire la réplication = toute la base exposée s'il est compromis ; et il casse lecture-après-écriture, transactions, `NOW()`. Le faire tourner séparément, désactivé par défaut, jamais dans une transaction.
9. **Entraide (`share`)** : la vérification des empreintes côté donneur ne protège pas les visiteurs ; il faut l'**intégrité des sous-ressources (SRI)** pour JS/CSS, un domaine séparé pour les miroirs, et un repli côté navigateur si un donneur est hors ligne (voir `MUTUAL_AID.md`).
10. **Interface d'administration** : vérifier Host/Origin (attaques DNS rebinding, CSRF), jeton d'installation à usage unique, échapper tout texte venant d'attaquants (chemins, brouillons) ; l'auto-optimisation ne doit **pas** modifier seule les limites du bouclier (référence empoisonnable).
11. **Défense par cible mouvante** : voir §19.4.
12. **Production** : TLS avec ACME, HTTP/2 et HTTP/3, règles PROXY protocol / X-Forwarded-For, rechargement à chaud, journaux respectueux de la vie privée, métriques Prometheus, solution de repli quand XDP n'est pas disponible (fréquent sur VPS et conteneurs).

### 21.3 Ce que la revue juge clairement juste
Défendre sans jamais riposter ; signalements en brouillon relus par un humain ; puzzles sans état et tables plafonnées ; prouver d'abord la partie la plus risquée ; Rust pour le cœur exposé ; administration locale par défaut.

---

## 22. La confiance : un score, jamais un passe-droit

Toute la vitesse du bouclier repose sur la confiance : les visiteurs de confiance sautent les vérifications. C'est donc aussi la première cible d'un attaquant patient : faire naviguer un botnet poliment pendant une semaine, gagner la confiance, puis frapper avec tout d'un coup, par la voie rapide.

Règle : **la confiance rend les choses moins chères, jamais aveugles.**

### 22.1 Un score qui monte lentement
- La confiance n'est plus un interrupteur oui/non mais un **score** (par exemple de 0 à 100) par groupe d'adresses (IPv4 ou IPv6 /64).
- Il **monte lentement** avec une bonne activité réelle : puzzle résolu, visites sur des jours différents, comportement normal (pages vues, rythme humain). Chaque jour ne peut ajouter qu'un petit montant, donc impossible de le gonfler vite.
- Il **descend vite** : un dépassement de limite fait perdre beaucoup de points, un abus le remet à zéro (avec bannissement).
- Il **s'érode** avec l'inactivité : un client disparu depuis des semaines redescend.
- Les avantages sont **progressifs** : un score moyen donne une limite plus large et moins de puzzles ; seul un score élevé donne la voie rapide.

### 22.2 Même la confiance a une limite de débit
- Un client de confiance a une **limite plus haute**, jamais aucune limite. Cette vérification coûte presque rien (un compteur en mémoire).
- *Déjà dans le code actuel : la limite de débit passe avant la voie rapide, et l'exemple de pipeline l'impose (`trusted_fast_path` requiert `rate_checked`).*

### 22.3 Le disjoncteur de confiance
- Le bouclier surveille le trafic de confiance **dans son ensemble** et apprend son rythme normal (par heure et par jour de la semaine).
- Si ce trafic monte soudain très au-dessus de la normale (par exemple 5 fois), c'est le signe que des comptes de confiance ont été « élevés » pour une attaque : le **disjoncteur** saute et **tout le monde repasse par les vérifications normales** (puzzle, filtrage) jusqu'au retour au calme. Les vrais visiteurs ne perdent qu'un peu de vitesse ; l'attaquant perd sa voie rapide.
- Il se réarme progressivement (par paliers) pour ne pas osciller, et chaque déclenchement est journalisé et visible dans l'interface d'administration.
- Le seuil ne doit pas être appris pendant une attaque (référence empoisonnée) : la référence se calcule sur des périodes calmes, et l'auto-optimisation ne la modifie pas seule.

### 22.4 Ce qui ne change pas
Confiance gagnée lentement, retirée instantanément ; les clients non-navigateurs ne gagnent jamais la confiance par eux-mêmes ; un bannissement l'emporte toujours sur la confiance.

---

## 23. Montée en charge automatique chez les hébergeurs cloud (option)

Le module `autoscale` peut **louer et rendre des serveurs tout seul** via les API des hébergeurs cloud (Hetzner Cloud, OVHcloud, Scaleway…), pour ajouter des nœuds de filtrage ou de cache quand le site grandit, puis les supprimer quand le calme revient.

### Règles (non négociables)
- **Option désactivée par défaut.** Rien n'est acheté tant que le propriétaire ne l'a pas activée explicitement.
- **Budget obligatoire.** Impossible d'activer l'option sans un **plafond mensuel** (et un nombre maximum de serveurs). Une fois le plafond atteint, plus aucun achat : Clodfa se rabat sur la dégradation gracieuse (instantanés, cache) et prévient le propriétaire.
- **On ne mesure que le trafic réel.** La décision se base uniquement sur le trafic que le bouclier a déjà **laissé passer** comme visiteurs réels, jamais sur le trafic d'attaque. Un attaquant ne peut donc pas forcer l'achat de serveurs pour faire payer son attaque.
- **Garde-fous supplémentaires** : hausse progressive (un serveur à la fois, avec un délai entre deux achats), retrait automatique quand la charge redescend, et si le trafic « réel » monte de façon anormale (par exemple quand le disjoncteur de confiance du §22 a sauté), pas d'achat sans confirmation.
- **Transparence** : chaque achat et chaque retrait est journalisé avec sa raison et son coût estimé, visible dans l'interface d'administration, avec une notification (e-mail ou autre).
- **Clés d'API protégées** : un jeton aux droits minimaux (créer et supprimer des serveurs d'un projet dédié, rien d'autre), stocké chiffré.
- **Mode essai** : `dry-run` qui montre ce qui aurait été acheté, sans rien acheter.

### Exemple de config
```yaml
autoscale:
  enabled: false            # désactivé par défaut
  provider: hetzner         # hetzner | ovh | scaleway | …
  budget_per_month: 50 EUR  # obligatoire pour activer
  max_servers: 4
  server_type: small        # selon l'hébergeur
  scale_up_when: cleared_load > 75% for 10m
  scale_down_when: cleared_load < 30% for 30m
  dry_run: true
```

Chaque hébergeur est un **plugin** derrière la même petite interface (créer, lister, supprimer un serveur, prix), donc la communauté peut en ajouter d'autres.
