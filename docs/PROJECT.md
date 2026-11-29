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
- Réutilise l'approche déjà conçue pour I'm Still Mine.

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

## 8. Décisions à prendre

1. **Structure : validée** → **un seul dépôt, un cœur, des modules en dossiers** (`core/`, `shield/`, …).
2. **Par quel module commencer ?** Recommandation : `shield` (le cœur historique et la meilleure vitrine).
3. **Pub ciblée ou non ?** Recommandation : **non ciblée** (cohérent avec la vie privée et la vitesse).
4. **Retrouver le vieux script Apache de 2002** et me l'envoyer.

---

## 9. Feuille de route suggérée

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
├── editor/        # l'éditeur visuel (drag-and-drop + heatmap)
├── sdk/           # petits SDK par langage (déclaration requires/provides/cost)
├── examples/      # exemples de pipelines
├── docs/
├── LICENSE        # Apache-2.0 ou MIT
└── README.md
```

---

## 11. En résumé

Clodfa, c'est **un cœur** (optimiser des pipelines early-exit, visuellement) et **des modules edge** (bouclier, cache, stats, pub, scaling) qu'on **héberge soi-même**, en **libre et gratuit**, en gardant tout **léger** pour que les gens l'adoptent. Le fil rouge : **mettre les choses pas chères d'abord, sortir tôt, et ne payer cher que quand il le faut** — pour protéger, accélérer, et faire économiser de l'argent à tout le monde.
