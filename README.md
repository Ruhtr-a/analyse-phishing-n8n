# Analyse de mail pour détection de phishing (à la demande avec n8n)

Vous ouvrez un mail douteux dans Gmail et vous cliquez sur **Analyser ce mail** (ou vous appliquez le libellé **`A-analyser`**). **n8n** fait analyser le mail par **quatre sources indépendantes** (VirusTotal, urlscan.io, contrôles techniques de l'expéditeur, IA **Groq**), calcule un **score global de 0 à 100** et vous envoie le **verdict** par mail, en quelques minutes.

Points forts de cette version (V5) :

- **VirusTotal ne reçoit aucun lien** : le workflow lui demande seulement s'il connaît déjà le lien, avec une **empreinte SHA-256** calculée localement. Les pièces jointes ne sont jamais envoyées non plus (empreinte seulement).
- Les liens sont **nettoyés** (sans identifiants, paramètres ni fragment) avant d'être envoyés à un service externe, et **defangés** dans le verdict (`hxxps://example[.]com`).
- Le texte du mail est **masqué** avant d'être envoyé à l'IA (adresses e-mail, longs numéros).

> Projet d'apprentissage en cybersécurité (automatisation SOC) et en n8n. Il ne remplace pas une solution de sécurité de messagerie en production.

## Sommaire

1. [Ce que fait le projet](#1-ce-que-fait-le-projet)
2. [Ce qu'il faut avant de commencer](#2-ce-quil-faut-avant-de-commencer)
3. [Installation pas à pas](#3-installation-pas-à-pas)
4. [Utiliser l'outil](#4-utiliser-loutil)
5. [Remettre en route après un redémarrage](#5-remettre-en-route-après-un-redémarrage)
6. [Dépannage](#6-dépannage)
7. [Comment ça marche](#7-comment-ça-marche)
8. [Confidentialité : ce qui part, et vers qui](#8-confidentialité--ce-qui-part-et-vers-qui)
9. [Tests réalisés](#9-tests-réalisés)
10. [Limites connues](#10-limites-connues)
11. [Pistes d'amélioration](#11-pistes-damélioration)
12. [Structure du dépôt](#12-structure-du-dépôt)
13. [Sécurité](#13-sécurité)
14. [Licence](#14-licence)

---

## 1. Ce que fait le projet

| Source | Ce qu'elle apporte |
| --- | --- |
| **Expéditeur** | SPF, DKIM, DMARC (lus dans l'en-tête ajouté par `mx.google.com`), `Reply-To` différent de l'expéditeur, nom d'affichage qui imite une marque, domaine qui ressemble à une marque (chiffres à la place de lettres) |
| **VirusTotal** | Liens : recherche par empreinte (rien n'est soumis). Pièces jointes (5 maximum) : recherche par SHA-256, le fichier n'est jamais envoyé |
| **urlscan.io** | Scan **privé** de chaque lien nettoyé (10 liens maximum, dédoublonnés) : score, rapport |
| **IA Groq** (`openai/gpt-oss-120b`) | Pourcentage de chance de phishing d'après le texte masqué, avec 1 à 5 raisons en français |

Le résultat est un mail `[Analyse phishing - OK|SUSPECT|ALERTE|RIEN A ANALYSER] <objet d'origine>` envoyé à votre adresse. Un mail sans lien ni pièce jointe est quand même analysé (expéditeur et IA).

## 2. Ce qu'il faut avant de commencer

### Matériel et logiciels

| Élément | Détail |
| --- | --- |
| Machine | Linux avec accès Internet. Testé : **Ubuntu 22.04** dans une VM (VMware Workstation, 4 Go de RAM, 2 processeurs, 20 Go de disque). Un serveur, un Raspberry Pi 4 ou un PC Linux conviennent aussi |
| Docker | Docker Engine (paquet `docker.io`), installé à l'étape 3.2 |
| n8n | Image Docker officielle `n8nio/n8n` (aucune installation séparée) |
| Navigateur | Pour l'interface n8n (`http://localhost:5678`) |

### Comptes à créer (tous gratuits)

| Compte | Pour quoi faire | Où |
| --- | --- | --- |
| **Gmail** | Recevoir les mails à analyser (IMAP) et envoyer le verdict (SMTP) | gmail.com |
| **VirusTotal** | Clé API (4 requêtes/minute, 500/jour, usage non commercial) | virustotal.com |
| **urlscan.io** | Clé API (scans privés limités à 50 par jour) | urlscan.io |
| **Groq** | Clé API pour l'IA | console.groq.com |
| **Google Apps Script** | Bouton dans Gmail (inclus avec le compte Gmail) | script.new |

> **Conseil :** utilisez une **adresse Gmail dédiée au projet** et non votre boîte personnelle. Le mot de passe d'application donne à n8n un accès complet à la boîte, et n8n marque les mails comme lus.

## 3. Installation pas à pas

Comptez environ une heure la première fois.

### 3.1 Préparer la machine virtuelle (si vous utilisez une VM)

1. Créez une VM Ubuntu 22.04 (4 Go de RAM, 2 processeurs, 20 Go de disque).
2. Réseau : choisissez le mode **NAT**. Avec le mode *Bridged*, la VM peut ne recevoir aucune adresse IPv4 (le DHCP ne répond pas).
3. Vérifiez la connexion, dans un terminal de la VM :
   ```bash
   ip a                 # une adresse inet doit apparaître sur ens33 (par exemple 192.168.x.x)
   ping -c 3 8.8.8.8    # doit répondre
   ```
   Si la VM n'a pas d'IP : `sudo nmcli device disconnect ens33 && sudo nmcli device connect ens33`.

### 3.2 Installer Docker

```bash
sudo apt update
sudo apt install -y docker.io
sudo usermod -aG docker $USER
```

Fermez puis rouvrez le terminal (pour que le groupe `docker` soit pris en compte), puis testez :

```bash
docker run --rm hello-world
```

> Si `apt` répond « lock held by unattended-upgr », Ubuntu fait des mises à jour : attendez quelques minutes.

### 3.3 Lancer n8n

```bash
docker run -d --name n8n --restart unless-stopped -p 5678:5678 \
  -e NODE_FUNCTION_ALLOW_BUILTIN=crypto \
  -v n8n_data:/home/node/.n8n n8nio/n8n
```

| Option | Rôle |
| --- | --- |
| `-d` | Tourne en arrière-plan |
| `--restart unless-stopped` | Redémarre tout seul avec la machine |
| `-v n8n_data:/home/node/.n8n` | Volume qui conserve workflows et identifiants, même si le conteneur est recréé |
| `NODE_FUNCTION_ALLOW_BUILTIN=crypto` | **Obligatoire** : autorise le calcul des empreintes SHA-256 (pièces jointes et liens). Sans lui : `Module 'crypto' is disallowed` |

Vérifiez : `docker ps` doit montrer le conteneur `n8n` avec le statut `Up`. Attendez 1 à 2 minutes qu'il démarre.

> Si `docker run` répond `container name "/n8n" is already in use`, le conteneur existe déjà : `docker start n8n`.

### 3.4 Ouvrir n8n

- **n8n et navigateur sur la même machine** : ouvrez `http://localhost:5678`.
- **n8n dans une VM VMware, navigateur sur Windows** : ajoutez une redirection de port : *Edit > Virtual Network Editor > VMnet8 > NAT Settings > Add*, hôte `5678` TCP vers `<IP de la VM>:5678`. Ouvrez ensuite `http://localhost:5678`. Sinon, ouvrez Firefox dans la VM.
- **n8n sur un serveur distant** : `ssh -L 5678:localhost:5678 utilisateur@IP-du-serveur`, puis `http://localhost:5678`. N'exposez pas n8n sur Internet sans HTTPS et authentification.

Au premier lancement, créez le **compte propriétaire** n8n (notez le mot de passe dans un gestionnaire de mots de passe).

### 3.5 Préparer Gmail

Dans le compte Gmail dédié :

1. **Activer IMAP** : Paramètres (roue dentée) > *Voir tous les paramètres* > *Transfert et POP/IMAP* > *Activer IMAP*.
2. **Créer le libellé** `A-analyser` (exactement ce nom, un libellé Gmail) : volet de gauche > *Créer un libellé*.
3. **Afficher le libellé en IMAP** : Paramètres > *Libellés* > ligne `A-analyser` > cocher **Afficher en IMAP**.
4. **Activer la validation en deux étapes** : myaccount.google.com > *Sécurité*.
5. **Générer un mot de passe d'application** : myaccount.google.com/apppasswords. Google affiche un code de 16 caractères **une seule fois** : copiez-le tout de suite, **sans les espaces**. (Google refuse le mot de passe normal pour les programmes tiers.)

### 3.6 Obtenir les clés API

| Service | Où trouver la clé |
| --- | --- |
| VirusTotal | virustotal.com > icône du profil > **API key** |
| urlscan.io | urlscan.io > *Settings & API* > **API Keys** > *New API key* |
| Groq | console.groq.com > **API Keys** > *Create API Key* (la clé n'est affichée qu'une fois) |

### 3.7 Créer les identifiants dans n8n

Dans n8n : menu **Credentials** > *Create credential* (ou directement depuis un nœud). Il en faut cinq.

| Identifiant (type) | Paramètres |
| --- | --- |
| **IMAP** | Utilisateur = votre adresse Gmail, mot de passe = le mot de passe d'application (sans espaces), hôte `imap.gmail.com`, port `993`, SSL/TLS activé |
| **SMTP** | Utilisateur = votre adresse Gmail, mot de passe = le même mot de passe d'application, hôte `smtp.gmail.com`, port `465`, SSL/TLS activé |
| **Header Auth** (VirusTotal) | Name = `x-apikey`, Value = clé API VirusTotal |
| **urlscan.io API** | Clé API urlscan.io (à créer depuis un nœud urlscan.io) |
| **Bearer Auth** nommé `Groq API` | Token = clé API Groq |

### 3.7 bis Vérifier le modèle Groq

Le modèle est fixé dans le nœud `Préparer IA` : `openai/gpt-oss-120b`. C'est un modèle de raisonnement : gardez `max_tokens` à `2000`, sinon la réponse est coupée. Si Groq répond `404 model_not_found` (les modèles disponibles dépendent du compte), listez-les avec un nœud HTTP Request temporaire `GET https://api.groq.com/openai/v1/models` (même identifiant) et remplacez `model` dans `Préparer IA`.

### 3.8 Importer et adapter le workflow

1. Dans n8n : **Workflows** > *Create workflow* > menu **⋯** > **Import from file**, puis choisissez `workflow/analyse-phishing-v5.json` de ce dépôt. Les nœuds apparaissent déjà reliés.
2. **Rattachez les identifiants** : ouvrez chaque nœud marqué d'une alerte et choisissez l'identifiant dans la liste.

   | Nœud | Identifiant |
   | --- | --- |
   | `Email Trigger (IMAP)` | IMAP |
   | `Send an Email` | SMTP |
   | `VT recherche URL`, `VT rapport fichier` | Header Auth (le même pour les deux) |
   | `urlscan soumettre`, `Get a scan` | urlscan.io API |
   | `Groq analyse` | Bearer Auth `Groq API` |

3. Dans **`Email Trigger (IMAP)`** : *Mailbox* = `A-analyser`, *Download Attachments* activé.
4. Dans **`Calculer le verdict`** et **`Verdict texte seul`** : remplacez `votre.adresse@gmail.com` (constante `MON_ADRESSE`, en haut du code) par l'adresse qui doit **recevoir le verdict**.
5. Dans **`Send an Email`** : renseignez *From Email* avec l'adresse Gmail dédiée.
6. Vérifiez que la constante **`MODE`** a **la même valeur** dans `Nettoyer URLs` et `Préparer IA` (`'sans-parametres'` par défaut, `'domaine-seul'` pour plus de confidentialité).
7. Vérifiez qu'**aucun nœud n'est épinglé** (icône d'épingle violette) : un nœud épinglé réutilise d'anciennes données.
8. Vérifiez que les nœuds `VT recherche URL`, `VT rapport fichier`, `Get a scan` et `Groq analyse` ont, dans l'onglet *Settings*, **On Error : Continue (using regular output)**. L'import le conserve normalement.
9. Enregistrez (`Ctrl+S`).
10. **Ne gardez qu'un seul workflow actif sur le libellé `A-analyser`** : si vous avez d'anciennes versions, désactivez-les (deux workflows enverraient chacun un verdict).

Avant de publier, faites un essai : dans le déclencheur IMAP, cliquez sur *Execute step* / *Test*, appliquez le libellé `A-analyser` à un mail **non lu**, puis lancez *Execute workflow*. Tous les nœuds doivent passer au vert. Puis cliquez sur **Publish** : le workflow tourne alors en continu.

### 3.9 Installer le bouton Gmail

Le bouton est un complément **Google Apps Script** personnel : il applique le libellé `A-analyser` au mail ouvert et le remet en non lu. n8n n'a donc pas besoin d'être accessible depuis Internet.

1. Ouvrez **script.new** (connecté avec le compte Gmail dédié) et donnez un nom au projet.
2. Remplacez le contenu de `Code.gs` par celui de `apps-script/Code.gs`.
3. *Paramètres du projet* (roue dentée) > cochez **Afficher le fichier manifeste « appsscript.json » dans l'éditeur**, puis remplacez son contenu par `apps-script/appsscript.json`.
4. *Services* (+) > ajoutez **Gmail API**, version **v1**.
5. **Déployer** > **Tester les déploiements** > **Installer**, puis acceptez l'écran d'autorisation (3 accès). « Application non validée par Google » est normal pour un script personnel : *Paramètres avancés* > *Accéder à…*.
6. Actualisez Gmail, ouvrez un mail, cliquez sur l'icône du complément dans la barre latérale droite, puis sur **Analyser ce mail**.

Le libellé doit s'appeler exactement `A-analyser` (constante `LABEL_NAME` dans `Code.gs`).

## 4. Utiliser l'outil

1. Ouvrez un mail dans Gmail et cliquez sur **Analyser ce mail** (ou appliquez le libellé `A-analyser` à un mail **non lu**).
2. Patientez quelques minutes (urlscan.io demande environ 30 secondes par lien).
3. Lisez le mail de verdict `[Analyse phishing - OK|SUSPECT|ALERTE|RIEN A ANALYSER] <objet d'origine>`.

> **Mail déjà lu ?** Le déclencheur ne traite que les mails non lus. Faites « Marquer comme non lu », puis appliquez le libellé. (Le bouton le fait pour vous.)

### Lire le verdict

| Étiquette | Score global | Que faire |
| --- | --- | --- |
| `OK` | Moins de 35 | Aucune menace détectée, mais ce n'est pas une preuve d'innocuité |
| `SUSPECT` | 35 à 69 | Ne cliquez pas, vérifiez l'expéditeur par un autre canal |
| `ALERTE` | 70 ou plus | Phishing probable : ne répondez pas, ne cliquez pas, signalez |
| `RIEN A ANALYSER` | | Mail sans lien ni pièce jointe jugé sain par l'expéditeur et l'IA |

Exemple (lien jamais vu de VirusTotal) :

```
[Analyse phishing - OK] Test v5 2

VERDICT : AUCUNE MENACE DETECTEE
Score global : 10/100

Details :
- VirusTotal : hxxps://example[.]com/inconnu-test-2c7d14e9 : lien inconnu de VirusTotal (non envoyé, aucune analyse)
- Fichier test n8n.txt : 0 malveillant(s), 0 suspect(s), 58 sans détection
- urlscan : hxxps://example[.]com/inconnu-test-2c7d14e9 : score 0
  Rapport : https://urlscan.io/result/...

Analyse de l'expéditeur :
SPF : pass | DKIM : pass | DMARC : pass
Aucune anomalie détectée

Analyse IA :
Score IA : 10/100 (legitime)
- Pas d'urgence ni de menace
- Aucune demande d'identifiants ou de paiement
```

## 5. Remettre en route après un redémarrage

Grâce à `--restart unless-stopped` et au volume `n8n_data`, n8n redémarre seul avec la machine : workflows et identifiants sont conservés.

1. Démarrez la VM / la machine, ouvrez un terminal.
2. Réseau : `ip a` (une IP), `ping -c 3 8.8.8.8`.
3. `docker ps` : la colonne `STATUS` de `n8n` doit afficher `Up`. Sinon : `docker ps -a` puis `docker start n8n`. Si le conteneur n'existe plus, relancez la commande `docker run` de l'étape 3.3 (les données sont dans le volume).
4. Attendez 1 à 2 minutes, ouvrez `http://localhost:5678` et vérifiez que le workflow porte le badge **Published**.

Avant d'éteindre : `docker stop n8n`, puis arrêtez proprement le système.

## 6. Dépannage

Quand une exécution échoue, ouvrez l'onglet **Executions**, repérez le nœud en rouge et regardez sa colonne **Input** : la cause y est presque toujours.

| Symptôme | Cause probable | Solution |
| --- | --- | --- |
| Aucun verdict reçu | Workflow non publié, mail déjà lu, libellé non visible en IMAP | Vérifier *Published*, marquer le mail non lu, cocher *Afficher en IMAP* |
| IMAP « Impossible de se connecter » | Mot de passe d'application mal copié (espaces) ou mot de passe normal utilisé | Régénérer un mot de passe d'application, coller sans espaces |
| `Module 'crypto' is disallowed` | Variable d'environnement absente | Recréer le conteneur avec `-e NODE_FUNCTION_ALLOW_BUILTIN=crypto` |
| `Cannot GET /` ou `ERR_CONNECTION_RESET` | n8n démarre encore | Attendre 1 minute, `Ctrl+F5` |
| `localhost:5678` inaccessible depuis Windows, OK dans la VM | Redirection de port VMware incorrecte | Vérifier l'IP de la VM (`ip a`) et la redirection (VMnet8 > NAT Settings) |
| Erreur 401 VirusTotal | Clé absente, mal collée, ou nom d'en-tête incorrect | Header Auth : Name `x-apikey`, Value = clé sans espace |
| Erreur 429 | Quota dépassé (VirusTotal : 4/minute, 500/jour ; urlscan.io : 50 scans privés/jour) | Attendre |
| `recherche indisponible` dans le verdict | Erreur VirusTotal autre que 404 (clé, quota) | Vérifier la clé et le quota |
| `Analyse IA indisponible` | Groq en échec (clé, modèle, quota) | Vérifier l'identifiant `Groq API` et le modèle (3.7 bis). Le verdict est quand même envoyé |
| `Referenced node '...' doesn't exist` | Un nœud a été renommé | Remettre le nom d'origine : certains codes citent les nœuds par leur nom (`Extract IOCs`, `Lire IA`...) |
| Liens absents du verdict, seul le fichier ressort | Objet `URL` utilisé dans un nœud Code (absent du bac à sable n8n) | Ne pas modifier `nettoyer-urls.js` avec `new URL(...)` |
| Deux verdicts pour un mail | Deux workflows actifs sur le même libellé | Désactiver les anciennes versions |
| Ancien mail dans les données | Nœud épinglé | Retirer les épingles |
| Nœud avec une alerte « credentials » | Identifiant non rattaché | Le sélectionner dans le nœud |

## 7. Comment ça marche

### Schéma du flux

```mermaid
flowchart TD
    B0[Bouton Gmail<br/>pose le libellé A-analyser] --> A
    A[Email Trigger IMAP<br/>libellé A-analyser] --> B[Analyse expéditeur]
    B --> C[Préparer IA<br/>nettoyage des liens et masquage]
    C --> D[Groq analyse]
    D --> E[Lire IA]
    E --> F[Extract IOCs<br/>liens + SHA-256 des pièces jointes]
    F --> NU[Nettoyer URLs<br/>sans identifiants, paramètres, fragment]
    NU --> G{Route par type}
    G -- url --> P[Préparer recherche VT<br/>empreinte SHA-256 du lien]
    P --> R[VT recherche URL<br/>GET /urls/empreinte]
    R --> S2[Résumé VT lien<br/>connu, inconnu, indisponible]
    G -- url --> U[urlscan soumettre]
    U --> V[Wait urlscan]
    V --> W[Get a scan]
    W --> X[Résumé urlscan]
    G -- file --> K[VT rapport fichier]
    G -- none --> N[Verdict texte seul<br/>defang]
    S2 --> M[Merge 3 entrées]
    X --> M
    K --> M
    M --> L[Calculer le verdict<br/>defang]
    L --> S[Send an Email<br/>vers votre adresse]
    N --> S
```

Chaque lien devient un item `url`, chaque pièce jointe un item `file`, un mail sans rien un item `none`. Le `Switch` envoie chaque item sur sa branche, le `Merge` réunit les résultats et un seul nœud Code calcule le verdict et rédige le mail.

### Les nœuds Code

Le code de chaque nœud Code est fourni dans `workflow/code/` (voir `workflow/README.md`). `Analyse expéditeur`, `Extract IOCs` et `Résumé urlscan` ne sont présents que dans l'export JSON.

### La recherche VirusTotal sans soumission

VirusTotal identifie chaque lien par le SHA-256 de son URL. `GET /api/v3/urls/{empreinte}` renvoie le rapport s'il existe, ou une erreur 404 si le lien n'a jamais été vu. Le lien n'est ni scanné ni ajouté à leur base.

| Cas | Ligne dans le verdict | Effet sur le niveau |
| --- | --- | --- |
| Lien connu | `VirusTotal : <lien> : 0 malveillant(s), 0 suspect(s), 93 sans détection (rapport vieux de 0 jour(s))` | 3 moteurs malveillants ou plus : alerte ; 1 malveillant ou suspect : suspect |
| Rapport de plus de 30 jours | Ajoute `! rapport ancien` | Aucun |
| Lien inconnu | `lien inconnu de VirusTotal (non envoyé, aucune analyse)` | Aucun |
| Recherche impossible (clé, quota…) | `recherche indisponible` | Aucun |

Nœuds de la branche : `Préparer recherche VT` (calcule `vtId`), `VT recherche URL` (HTTP Request `GET https://www.virustotal.com/api/v3/urls/{{ $json.vtId }}`, Header Auth, On Error : Continue), `Résumé VT lien` (connu, inconnu ou indisponible, âge du rapport).

### Le score global

| Élément | Règle |
| --- | --- |
| Base | Score IA (0 si l'IA est indisponible) + 6 par point d'anomalie de l'expéditeur, plafonné à 100 |
| Plancher : VirusTotal ou urlscan en alerte | Score au moins 90 |
| Plancher : DMARC en échec | Score au moins 60 |
| Plancher : VirusTotal ou urlscan suspect | Score au moins 50 |
| Étiquette du score | Moins de 35 : `OK` ; de 35 à 69 : `SUSPECT` ; 70 ou plus : `ALERTE` |
| Étiquette finale | La plus grave entre celle du score et celle des règles dures |

**L'IA ne peut que durcir un verdict** : les planchers sont posés par des règles dures qu'elle ne peut pas abaisser.

Niveaux des sources : VirusTotal « alerte » à 3 moteurs malveillants ou plus, « suspect » dès 1 moteur malveillant ou suspect ; urlscan « alerte » si le scan est classé malveillant, « suspect » si son score est supérieur à 0. Ces seuils sont provisoires.

### Points d'anomalie de l'expéditeur

| Contrôle | Points |
| --- | --- |
| `authentication-results` absent ou non ajouté par `mx.google.com` | 2 |
| DMARC différent de `pass` | 2 |
| SPF différent de `pass` | 1 |
| DKIM différent de `pass` | 1 |
| Domaine du `Reply-To` différent de celui de l'expéditeur | 2 |
| Nom d'affichage qui cite une marque dont le domaine n'est pas celui de l'expéditeur | 2 |
| Nom d'affichage qui contient une adresse d'un autre domaine | 2 |
| Domaine qui ressemble à une marque (chiffres à la place de lettres) | 3 |

### Protections liées à l'IA

- Le mail est enfermé entre `<mail>` et `</mail>` avec l'ordre de ne suivre aucune instruction qu'il contient. Seules les vérifications calculées par le système sont présentées comme fiables.
- Le verdict de l'IA est **recalculé depuis son score** (moins de 35 : `legitime`, 35 à 69 : `suspect`, 70 ou plus : `phishing`).
- Groq est en « On Error : Continue » : une panne ne bloque pas l'analyse.

## 8. Confidentialité : ce qui part, et vers qui

| Destination | Ce qui est envoyé | Protection |
| --- | --- | --- |
| VirusTotal (liens) | Une **empreinte SHA-256** de l'URL nettoyée, en lecture seule | Aucune soumission, aucun scan. Fichiers : empreinte seulement |
| urlscan.io | Le lien, sans identifiants, paramètres ni fragment | Scans privés |
| Groq | Texte du mail masqué | HTML retiré, liens nettoyés, e-mails remplacés par `[email]@domaine`, suites de 6 chiffres ou plus remplacées par `[numéro]`, 3000 caractères maximum |
| Votre boîte (verdict) | Rapport | Liens defangés (`hxxps://example[.]com`), sauf le rapport urlscan.io |

### Le réglage `MODE`

Constante en haut de `Nettoyer URLs` et `Préparer IA`. **Elle doit avoir la même valeur dans les deux nœuds.** Elle détermine aussi l'URL dont on calcule l'empreinte.

| `MODE` | `https://exemple.com/page?token=ABC#haut` devient | Usage |
| --- | --- | --- |
| `'sans-parametres'` (défaut) | `https://exemple.com/page` | Bon compromis : le chemin aide la détection |
| `'domaine-seul'` | `https://exemple.com/` | Plus strict : un chemin peut lui aussi contenir un jeton |

## 9. Tests réalisés

| Test | Résultat |
| --- | --- |
| `Préparer recherche VT` sur `https://example.com/page` | `vtId` de 64 caractères hexadécimaux, identique à l'`id` renvoyé par VirusTotal |
| `VT recherche URL` sur ce lien | Réponse de type `url` avec `last_analysis_stats` (lien connu) |
| `Résumé VT lien` sur ce lien | `known: true`, 0 malveillant, 0 suspect, 93 sans détection, `ageDays: 0` |
| `Calculer le verdict` avec ce résumé | Ligne VirusTotal defangée avec l'âge du rapport |
| Lien jamais vu (donnée épinglée modifiée) | 404 reconnue : `known: false`, `unavailable: false` |
| Essai de bout en bout, lien jamais vu avec paramètre | `OK`, 10/100 ; ligne « lien inconnu… » ; paramètre et fragment absents ; rapport urlscan cliquable ; pièce jointe analysée |
| Mail avec `?token=SECRET123#haut` | `SECRET123` absent des services externes et du verdict |
| Mail sans lien ni pièce jointe | `RIEN A ANALYSER`, aucune erreur |
| Panne de l'IA (URL volontairement fausse) | Mail envoyé, mention « Analyse IA indisponible » |
| Texte seul piégé (suspension de compte, mot de passe demandé) | `ALERTE`, 90/100, détecté par l'IA seule |
| Code hors n8n avec réponses simulées (connu à 40 jours, 404, quota 429) | Les trois cas sont distingués |
| Erreur 429 en conditions réelles, lien connu classé malveillant, `MODE = 'domaine-seul'`, planchers d'alerte | **Non testés en réel** (vérifiés par lecture du code) |

## 10. Limites connues

- **Moins de détection pour les liens récents** : un lien de phishing neuf n'a généralement jamais été soumis à VirusTotal et reste « inconnu ». La détection repose alors sur urlscan.io, l'expéditeur et l'IA. Un lien inconnu n'est ni un bon ni un mauvais signe.
- **Rapport possiblement ancien** : le verdict indique l'âge du rapport.
- **urlscan.io reçoit toujours le lien** (nettoyé) : la V5 ne protège que VirusTotal.
- **Une empreinte n'est pas un secret** : le SHA-256 d'une URL facile à deviner peut être retrouvé par essai.
- **Correspondance exacte de l'URL** : si VirusTotal normalise une URL autrement que le workflow, la recherche répondra « inconnu » même si le lien est connu.
- **Association par position** dans `Résumé VT lien` : n'insérez pas de nœud qui filtre ou réordonne les items entre `VT recherche URL` et lui.
- Retirer les paramètres peut faire perdre un indice ; le chemin peut contenir un jeton ; les adresses e-mail ne sont pas defangées dans le verdict.
- **IA variable** (un même mail a reçu 30, 12 puis 5 selon le prompt) ; injection de prompt atténuée, pas supprimée ; pondérations arbitraires, non calibrées.
- **Gmail uniquement** (l'authentification de l'expéditeur n'est fiable qu'avec l'en-tête de `mx.google.com`) ; mails **non lus** uniquement ; mails en image non analysés ; contenu au-delà de 3000 caractères ignoré.
- **Le bouton dépend de Google** : script personnel non validé, autorisations à accepter.
- **Quotas** : VirusTotal 4 requêtes par minute et 500 par jour (usage non commercial), urlscan.io 50 scans privés par jour, Groq selon l'offre gratuite.
- **Une absence de détection n'est pas une preuve d'innocuité.**

## 11. Pistes d'amélioration

1. Prise en charge de **Hotmail / Outlook.com** (OAuth2) et de plusieurs boîtes.
2. **Soumission optionnelle** des seuls liens inconnus, derrière un réglage désactivé par défaut.
3. Modèle **local** (Ollama) pour que le texte des mails ne quitte jamais la machine.
4. Alternative à urlscan.io qui ne visite pas le lien (listes de réputation, recherche de scans existants).
5. Comparer le texte et la destination des liens, âge du domaine de l'expéditeur.
6. Calibrer les pondérations sur un jeu de mails connus ; historique des verdicts.

## 12. Structure du dépôt

```
.
├── README.md                      # ce guide
├── LICENSE
├── apps-script/
│   ├── Code.gs                    # bouton Gmail
│   └── appsscript.json            # manifeste du complément
├── workflow/
│   ├── README.md                  # détail des nœuds Code
│   ├── analyse-phishing-v5.json   # export n8n (sans clés ni adresses)
│   └── code/                      # code des nœuds Code
└── docs/
    └── screenshots/               # captures d'écran (adresses masquées)
```

## 13. Sécurité

- Ne jamais committer de **clé API** (VirusTotal, urlscan.io, Groq), de **mot de passe d'application** ni d'identifiant n8n.
- Le workflow exporté ne contient que les **noms** des identifiants, pas leurs valeurs. Avant de publier un nouvel export, cherchez `apikey`, `password`, `Bearer`, votre adresse e-mail et les données épinglées (`pinData`).
- Masquez les adresses, noms de machine, adresses IP et liens de rapports urlscan sur les captures d'écran.
- Régénérez toute clé ou tout mot de passe d'application qui aurait été exposé.
- Ne pas exposer l'interface n8n sur Internet sans authentification et HTTPS.
- Le texte des mails analysés part (masqué) chez Groq, et les liens chez urlscan.io : ne pas l'utiliser pour des mails confidentiels.

## 14. Licence

MIT, voir le fichier `LICENSE`.
