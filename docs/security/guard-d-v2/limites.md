# Limites connues (Guard D V2 et importation Drive)

1. **Marques logicielles inconnues** (QRadar, Burp, Jenkins, Kali Linux, Grammarly en sujet de phrase) : encore prises
   pour des noms. Aucune liste d'exceptions n'a été ajoutée ; le test de régression correspondant est `xfail` strict.
   Piste : un modèle contextuel multilingue (E4–E6) à mesurer en local.
2. **Darija en alphabet latin** (« dyal », « wach », « hadi ») : faux positifs ; spaCy fr/en n'a pas ce vocabulaire.
3. **Noms en écriture arabe** : faux négatifs, sauf indice fort. Aucun modèle arabe n'a pu être téléchargé ici.
4. **Prénoms rares sans indice** (« Oumaima a validé ») : non vus par spaCy.
5. **FPR légitime 0,105 sur le test officiel** : au-dessus de la cible de 2 %. L'échantillon légitime du test est
   petit (19 exemples) ; un seul faux positif vaut 5,3 points.
6. **E4 à E7 non mesurés** (accès Hugging Face refusé). Aucun chiffre n'est avancé pour ces modèles.
7. **Piiranha** : licence ambiguë (MIT annoncé, CC BY-NC-ND sur la fiche) : à vérifier avant tout usage.
8. **Importation Drive** : octets conservés en mémoire du backend (perdus au redémarrage, 60 min par défaut) ;
   tests Spring avec PostgreSQL non exécutés ici (pas de Docker) ; aucun test réel Google/Qwen exécuté depuis cet
   environnement : la validation réelle reste à faire par l'utilisatrice.
9. **Phishing, compteurs (8 e-mails affichés comme 13 analyses), qualité des tableaux** : non traités dans cette PR,
   faute de temps ; à reprendre dans une PR séparée.
