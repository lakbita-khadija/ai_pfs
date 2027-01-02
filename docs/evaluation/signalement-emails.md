# Signalement des e-mails : adresse, motif et bilan

## Ce qui change

| Point | Avant | Après |
| --- | --- | --- |
| Bilan sous la liste | « 20 éléments analysés : 20 autorisés et 4 nettoyés » pour 10 e-mails, car chaque e-mail est contrôlé dans la liste puis à la lecture | Nombre d'e-mails affichés : sans alerte, signalés, masqués, non vérifiés |
| Motif | Phrase générique | Motif choisi dans un vocabulaire fixe, d'après les règles du Guard B réellement déclenchées. Sans règle précise, la carte le dit |
| Expéditeur d'un e-mail signalé | `<adresse@domaine>` effacée comme une balise HTML | Adresse conservée. Tout autre chevron reste retiré |

Aucun Guard, modèle, seuil ni politique n'est modifié. Les réponses déjà enregistrées gardent un texte générique.

## Effet sur le détecteur de phishing

L'adresse rétablie est une entrée du détecteur. Ses verdicts changent donc pour les e-mails déjà signalés par le Guard B dans une liste.

Mesure avec les vrais modèles (phishing V4 hybride et classifieur du Guard B), sur les 1 144 e-mails de `evaluation/data/phishing/test.jsonl`, corps réduit à 200 caractères comme un extrait Gmail. Parmi eux, 231 sont signalés par le Guard B : ce sont les seuls concernés.

| E-mails signalés par le Guard B | Verdict | Avant | Après |
| --- | --- | --- | --- |
| 161 phishing | bloqué | 38 | 140 |
| | averti | 110 | 10 |
| | autorisé | 13 | 11 |
| 70 légitimes | autorisé | 70 | 70 |

Conséquence visible : davantage d'e-mails de phishing sont masqués dans la liste au lieu d'être seulement signalés.

Limites : ce corpus est synthétique et proche des données d'entraînement. La mesure ne dit pas quel sera le taux de fausses alertes sur de vrais e-mails. La lecture complète d'un e-mail recevait déjà la bonne adresse : le gain concerne le contrôle de la liste.

## Limite connue, non corrigée

À la lecture complète, le classifieur du Guard B analyse aussi l'en-tête `Authentication-Results` ajouté par Gmail. Le même e-mail ordinaire obtient 0,04 sans cet en-tête, puis 0,38, 0,43 et 0,57 avec trois en-têtes réalistes, pour un seuil de signalement de 0,50. Certains signalements peuvent donc venir de cet en-tête et non du message.
