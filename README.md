# Veille informatique

Deux veilles personnelles (FR/EN) sur le même site, cybersécurité et intelligence artificielle, mises à jour toutes les heures : **https://daxow.github.io/veille-cyber/**

## Fonctionnement

- Cyber : sources officielles (CERT-FR, ANSSI, Cybermalveillance, CERT Santé, Centre canadien, CERT-EU, Europol, CISA dont le catalogue KEV, NCSC…), médias spécialisés et équipes de recherche (Google, Microsoft, Talos, Unit 42, Check Point…).
- IA : laboratoires (OpenAI, Anthropic, Google DeepMind, Mistral AI, Hugging Face…) et médias spécialisés français et internationaux.
- Environ 145 sources au total, listées dans `collector/sources.py` avec leur veille. Chaque article est rangé dans une seule veille, d'après sa source et son titre.
- Les articles sur un même sujet sont regroupés, y compris entre le français et l'anglais.
- Chaque actualité reçoit une catégorie, une gravité et une note de fiabilité sur 5 (source officielle, recoupement, exploitation confirmée).
- L'historique couvre 30 jours.
- GitHub Actions lance la collecte toutes les heures et publie le site sur GitHub Pages. Le dépôt ne garde qu'un seul commit.

## Utilisation

- Bascule Cyber / IA en haut du menu, même mise en page pour les deux.
- Vues : À la une (par importance), Tout le fil (par date), Favoris ; filtres et recherche. Un point signale les articles pas encore vus.
- Installable comme une app : sur téléphone, « Ajouter à l'écran d'accueil ».

## Alertes push (optionnel)

Abonne-toi à un sujet secret dans l'app [ntfy](https://ntfy.sh), puis ajoute ce sujet dans le secret `NTFY_TOPIC` du dépôt (Settings → Secrets → Actions). Tu recevras alors une notification pour chaque faille exploitée ou alerte critique fiable.

## En local

```sh
pip install -r requirements.txt
python collector/collect.py && cp -r data site/ && python -m http.server -d site
```
