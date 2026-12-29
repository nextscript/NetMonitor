NetMonitor: eigene Sprachpakete / your own language packs

DEUTSCH
1. en.json kopieren und umbenennen, zum Beispiel in sv.json. Der Dateiname ist das Kürzel der Sprache.
2. Oben "name" (so heißt die Sprache in der Auswahl) und "locale" (Zahlen- und Datumsformat, z. B. sv) anpassen.
3. In "texts" nur die rechte Seite übersetzen. Links steht der deutsche Originaltext, er muss bleiben.
   %1, %2 und %L1 sind Platzhalter und müssen auch rechts vorkommen. \n ist ein Zeilenumbruch.
   Leerzeichen am Anfang oder Ende bitte übernehmen.
4. Als UTF-8 speichern, NetMonitor neu starten und die Sprache unter Einstellungen wählen.
Fehlende Texte erscheinen auf Englisch. Eine Datei mit Schreibfehlern (Komma, Anführungszeichen) fehlt in der Auswahl.
Mitgelieferte Dateien werden bei einem Update überschrieben. Eigene Änderungen daher unter neuem Namen
speichern, z. B. en-eigen.json. Unter "Programme" braucht das Speichern Administratorrechte.

ENGLISH
1. Copy en.json and rename it, for example to sv.json. The file name is the language id.
2. Change "name" (shown in the list) and "locale" (number and date format, e.g. sv) at the top.
3. In "texts" translate only the right-hand side. The left-hand side is the German original and must stay.
   %1, %2 and %L1 are placeholders and must also appear on the right. \n is a line break.
   Keep spaces at the beginning or end.
4. Save as UTF-8, restart NetMonitor and choose the language under Settings.
Missing texts appear in English. A file with syntax errors (comma, quotes) does not appear in the list.
Updates overwrite the supplied files, so save your own changes under a new name, e.g. en-custom.json.
