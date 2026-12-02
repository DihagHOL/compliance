# Compliance-Cron

Täglicher Lauf über GitHub Actions (`.github/workflows/compliance-cron.yml`), der erledigt,
was eine statische SPA nicht kann: zeitgesteuerte Erinnerungen, Eskalationen, Fristüberwachung
und der Wochenbericht.

## Aufgaben des Laufs

| Schritt | Inhalt | Empfänger |
|---|---|---|
| 1 | VVT- und AV-Prüfungen sowie Verträge mit Ende in ≤ 60 Tagen | DSB |
| 2 | Betroffenenanfragen: 7 und 2 Tage vor Fristende, nach Ablauf Eskalation | Bearbeiter + DSB / DSB, CISO, Administratoren |
| 3 | montags: Datenschutz-Wochenbericht mit Anfragen, fälligen Prüfungen und TOM | DSB, CISO, Administratoren |
| 4 | täglich: PIM-Aktivierungen nach `Compliance_PIMAktivierungen` sichern (Anlage 3 § 9) | keine Mail |
| 5 | täglich: Höchstzahlen der Admin-Rollen prüfen (Anlage 3 § 11); Mail nur, wenn sich eine Überschreitung neu ergibt oder ändert | Verantwortlicher aus den Einstellungen („Rollen- und Berechtigungskonzept“), sonst CISO |
| 6 | täglich: Änderungen von Konten mit Admin-Rollen aus dem Entra-Verzeichnisprotokoll nach `Compliance_Adminprotokoll` sichern | keine Mail |
| 7 | täglich: Zugriffe von Konten mit Admin-Rollen auf fremde Postfächer und OneDrives sowie ihre Exchange-, SharePoint- und Compliance-Verwaltung aus dem einheitlichen Überwachungsprotokoll nach `Compliance_Adminprotokoll` sichern | keine Mail |

Schritt 4 läuft auch, wenn die Erinnerungen in der App abgeschaltet sind. PIM hält Aktivierungen nur
etwa 30 Tage vor; ohne diese Sicherung fehlen der Quartalsübersicht für den KBR Daten, sobald niemand
die Ansicht „Admin-Rollen“ öffnet. Die App sichert beim Öffnen ebenfalls.

Schritt 5 zählt je Rolle die gleichzeitig aktiven personenbezogenen Rolleninhaber (dauerhaft oder gerade
aktiviert) und vergleicht sie mit der Höchstzahl aus `js/pim.js`. Nicht gezählt werden berechtigte Personen,
Notfallkonten (Einstellung und Rollenregister), technische Konten und Dienstprinzipale. Die Mail nennt Rollen
und Zahlen, keine Namen; gelesen werden nur Konto, Rolle und Art der Zuweisung, keine Anmelde- oder
Aktivitätsdaten. Der zuletzt gemeldete Stand liegt in `Compliance_Konfiguration` unter dem Titel
`PimHoechstzahlen`, damit keine tägliche Mail entsteht. Kann der Cron die Konten nicht lesen, wird nichts gemeldet
und der Lauf schreibt einen Hinweis ins Protokoll. Schritt 5 gehört zu den Erinnerungen und entfällt, wenn sie
abgeschaltet sind.

Schritt 6 liest je Konto mit Admin-Rolle (gerade wirksame Zuweisung oder PIM-Aktivierung in den letzten 30 Tagen)
die Ereignisse des Entra-Verzeichnisprotokolls, ein neues Konto ab 30 Tagen, ein bekanntes ab seinem jüngsten
gesicherten Eintrag minus zwei Tage. Doppelte erkennt er an der Ereignis-ID. Gespeichert werden Zeit, Konto, Kategorie,
Aktivität, Dienst, betroffene Objekte und Ergebnis, nicht aber IP-Adresse, geänderte Werte oder Anmeldungen.
Ereignisse ohne Benutzerangabe (Dienste, die im Namen eines Kontos lesen) werden übersprungen. Schritt 6 läuft auch,
wenn die Erinnerungen abgeschaltet sind. Ohne die Anwendungsberechtigung `AuditLog.Read.All` oder ohne die Liste
wird er mit Hinweis im Protokoll übersprungen. Gelöscht wird nichts.

Schritt 7 legt für dieselben Konten eine Suche im einheitlichen Überwachungsprotokoll an (Graph
`/security/auditLog/queries`, zuerst beta, sonst v1.0), wartet bis zu 15 Minuten auf das Ergebnis und liest die
letzten sieben Tage. Die Auswertung ist dieselbe wie in `js/pim.js` (`auditPruefZeile`, `auditAggregiere`):
Zugriffe auf fremde Postfächer und OneDrives werden je Tag, Konto, Objekt und Vorgang zu einer Zeile mit
`Anzahl` zusammengefasst (Title = `zug|…` oder `od|…`), Exchange-, SharePoint- und Compliance-Verwaltung
je Datensatz (Title = Datensatz-ID). Parameter mit Kennwort, Token oder Geheimnis im Namen werden verworfen, es
gibt keine Inhalte, Betreffs, Dateinamen oder IP-Adressen. Wächst die Zahl eines Tages bei einem späteren Lauf,
wird `Anzahl` der vorhandenen Zeile nachgezogen. Der Schritt läuft auch bei abgeschalteten Erinnerungen und wird
mit Hinweis übersprungen, wenn die Liste fehlt, ihr die Spalte `Anzahl` fehlt (App: Einstellungen, „Listen prüfen /
anlegen“) oder die Anwendungsberechtigung `AuditLogsQuery.Read.All` nicht erteilt ist.

Risiken, Maßnahmen und Vorfälle erinnert der Cron des RMS (`richtlinienmanagementsystem/scripts/erinnerungen.mjs`).

Alle Mails verlinken direkt auf den Eintrag (`?ansicht=…&eintrag=bereich:id`). Fehlt eine Liste
noch (z. B. `Compliance_Anfragen` direkt nach einem Update), wird der Schritt übersprungen.

Die fachlichen Einstellungen (Empfänger, Fristen, `erinnerungenAktiv`) stehen in der
SharePoint-Liste `Compliance_Konfiguration` und werden in der App gepflegt – nicht hier.

## Benötigte Secrets (Repository → Settings → Secrets and variables → Actions)

| Secret | Inhalt |
|---|---|
| `CC_TENANT_ID` | `fdb70646-023a-403b-a4b9-1f474a935123` |
| `CC_CLIENT_ID` | App-Registrierung „DIHAG Cron-Job" (`089bf9ad-2d9a-4cbc-b85d-88b4484af0bb`) |
| `CC_CLIENT_SECRET` | Geheimnis dieser App – **niemals im Repository ablegen** |

Anwendungsberechtigungen (Admin-Zustimmung erforderlich):

* `Sites.ReadWrite.All` – oder besser `Sites.Selected` mit `write`-Grant auf `/sites/IT`
* `Mail.Send` – empfohlen über eine Application Access Policy in Exchange Online auf das
  Postfach `administrator@dihag.com` beschränken
* `AuditLog.Read.All` – nur lesend, für Schritt 6 (Admin-Protokoll). Fehlt sie, wird der Schritt mit Hinweis übersprungen.
* `AuditLogsQuery.Read.All` – nur lesend, für Schritt 7 (Prüfprotokolle). Fehlt sie, wird der Schritt mit Hinweis übersprungen.
* `RoleAssignmentSchedule.Read.Directory` – nur lesend, für die Schritte 4 und 5. Fehlt sie, werden die
  Schritte mit Hinweis übersprungen. Schritt 5 braucht zusätzlich das Lesen der Konten (`$expand=principal`);
  genügt die Berechtigung dafür nicht, steht das im Protokoll und es wird nichts gemeldet.

## Umgebungsvariablen (im Workflow gesetzt)

| Variable | Standard |
|---|---|
| `CC_SITE_HOST` | `dihag.sharepoint.com` |
| `CC_SITE_PATH` | `/sites/IT` |
| `CC_SENDER` | `administrator@dihag.com` |
| `CC_APP_URL` | `https://compliance.dihag.de/` |
| `CC_DRY_RUN` | `true` bei manuellem Start mit Testlauf |

## Testlauf

GitHub → Actions → **Compliance Cron** → *Run workflow* → `dry_run = true`.
Es wird nichts versendet und nichts geschrieben; das Protokoll zeigt, was passiert wäre.

Lokal:

```bash
CC_TENANT_ID=... CC_CLIENT_ID=... CC_CLIENT_SECRET=... CC_DRY_RUN=1 python cron/compliance_cron.py
```

## Sicherheitsnetze im Skript

* ohne Secrets: sofortiger, grüner Abbruch
* Versand nur an Adressen der eigenen Absenderdomäne
* je Datensatz eine Erinnerungsmarke (`Erinnert`), damit nicht täglich dieselbe Mail geht
* jeder Schritt ist gekapselt – ein Fehler stoppt den Rest des Laufs nicht
