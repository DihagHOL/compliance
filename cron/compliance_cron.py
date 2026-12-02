#!/usr/bin/env python3
"""DIHAG Compliance-Cockpit – Cron-Job (App-only, Microsoft Graph).

Laeuft taeglich via GitHub Actions und erledigt, was die SPA im Browser nicht
kann (zeitgesteuerte Erinnerungen und Berichte):

  1. Datenschutz: faellige VVT- und AV-Vertragspruefungen an den DSB
  2. Betroffenenanfragen: Antwortfrist nach Art. 12 Abs. 3 DSGVO
  3. Montags: Datenschutz-Wochenbericht an DSB, CISO und Administratoren
  4. PIM: Aktivierungen von Admin-Rollen sichern (Anlage 3 Par. 9 der KBV);
     PIM selbst haelt sie nur etwa 30 Tage vor
  5. PIM: Hoechstzahlen der Rollen pruefen (Anlage 3 Par. 11); bei Ueberschreitung
     Mail an den Verantwortlichen (ISB/IT-Leitung), ohne Namen
  6. Admin-Protokoll: Aenderungen von Konten mit Admin-Rollen aus dem Entra-
     Verzeichnisprotokoll nach Compliance_Adminprotokoll sichern (Entra haelt
     sie nur 30 Tage), keine Mail
  7. Pruefprotokolle: Zugriffe der Administratoren auf fremde Postfaecher und OneDrives,
     Exchange-, SharePoint- und Compliance-Verwaltung aus dem einheitlichen
     Ueberwachungsprotokoll, je Tag zusammengefasst, ebenfalls nach
     Compliance_Adminprotokoll; braucht AuditLogsQuery.Read.All, keine Mail

Controls/SoA, Risiken, Vorfaelle und Massnahmen fuehrt das RMS; dessen eigener
Cron (richtlinienmanagementsystem/scripts/erinnerungen.mjs) erinnert dort.

Alle Mails verlinken direkt auf den betroffenen Eintrag in der App.

Nur Python-Standardbibliothek. Konfiguration ueber Umgebungsvariablen
(siehe cron/README.md); die fachlichen Einstellungen (Empfaenger, Fristen)
kommen aus der SharePoint-Liste Compliance_Konfiguration, gepflegt in der App.

Ohne gesetzte Secrets endet der Lauf als gruener No-op.
"""

import os
import re
import sys
import json
import time
import datetime
import urllib.request
import urllib.parse
import urllib.error
from html import escape as _html_escape

TENANT = os.environ.get("CC_TENANT_ID", "")
CLIENT = os.environ.get("CC_CLIENT_ID", "")
SECRET = os.environ.get("CC_CLIENT_SECRET", "")
HOST = os.environ.get("CC_SITE_HOST", "dihag.sharepoint.com")
SITEPATH = os.environ.get("CC_SITE_PATH", "/sites/IT")
SENDER = os.environ.get("CC_SENDER", "administrator@dihag.com")
APP_URL = os.environ.get("CC_APP_URL", "https://compliance.dihag.de/")
DRY_RUN = os.environ.get("CC_DRY_RUN", "").lower() in ("1", "true", "ja")

L_VVT = "Compliance_VVT"
L_AVV = "Compliance_AVV"
L_TOM = "Compliance_TOM"
L_ANFRAGEN = "Compliance_Anfragen"
L_PIM = "Compliance_PIMAktivierungen"
L_KONFIG = "Compliance_Konfiguration"
L_REGISTER = "Compliance_Rollenregister"
L_ADMINPROTOKOLL = "Compliance_Adminprotokoll"
KONFIG_HOECHSTZAHL = "PimHoechstzahlen"

GRAPH = "https://graph.microsoft.com/v1.0"

# Uhrzeiten (z. B. Kenntnis einer Datenpanne) werden in der App in deutscher
# Zeit erfasst, nicht in UTC.
try:
    from zoneinfo import ZoneInfo
    ZONE = ZoneInfo("Europe/Berlin")
except Exception:  # ohne Zeitzonendaten notfalls UTC
    ZONE = datetime.timezone.utc
NOW = datetime.datetime.now(datetime.timezone.utc)
HEUTE = NOW.date()

if not (TENANT and CLIENT and SECRET):
    print("Keine Zugangsdaten gesetzt (CC_TENANT_ID/CC_CLIENT_ID/CC_CLIENT_SECRET) – nichts zu tun.")
    sys.exit(0)


# --------------------------------------------------------------------------
# Graph-Grundfunktionen
# --------------------------------------------------------------------------

def get_token():
    data = urllib.parse.urlencode({
        "client_id": CLIENT,
        "client_secret": SECRET,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }).encode()
    url = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    with urllib.request.urlopen(urllib.request.Request(url, data=data)) as r:
        return json.load(r)["access_token"]


TOKEN = get_token()


def api(method, path, body=None):
    url = path if path.startswith("http") else GRAPH + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + TOKEN)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            txt = r.read().decode()
            return json.loads(txt) if txt else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode()[:400]}")


SITE_ID = api("GET", f"/sites/{HOST}:{SITEPATH}")["id"]


def all_items(list_name):
    out, url = [], f"/sites/{SITE_ID}/lists/{list_name}/items?expand=fields&$top=200"
    while url:
        d = api("GET", url)
        out += d["value"]
        url = d.get("@odata.nextLink")
    return out


def items_oder_leer(list_name):
    """Wie all_items, liefert aber [], wenn die Liste (noch) nicht existiert."""
    try:
        return all_items(list_name)
    except RuntimeError as e:
        if "-> 404" in str(e):
            print(f"Hinweis: Liste {list_name} existiert noch nicht, übersprungen.")
            return []
        raise


def patch_fields(list_name, item_id, fields):
    if DRY_RUN:
        print(f"  [dry-run] PATCH {list_name}/{item_id}: {fields}")
        return
    api("PATCH", f"/sites/{SITE_ID}/lists/{list_name}/items/{item_id}/fields", fields)


def create_item(list_name, fields):
    if DRY_RUN:
        print(f"  [dry-run] POST {list_name}: {fields.get('Title')}")
        return
    api("POST", f"/sites/{SITE_ID}/lists/{list_name}/items", {"fields": fields})


def send_mail(to, subject, html):
    # Doppelte Empfänger (z. B. Bearbeiter ist zugleich DSB) nur einmal anschreiben.
    empfaenger = list(dict.fromkeys(a.strip().lower() for a in (to if isinstance(to, list) else [to]) if a and a.strip()))
    if not empfaenger:
        return
    absender_domain = SENDER.split("@")[-1].lower()
    # Sicherheitsnetz: nur an die eigene Domain versenden.
    empfaenger = [a for a in empfaenger if a.split("@")[-1].lower() == absender_domain]
    if not empfaenger:
        return
    if DRY_RUN:
        print(f"  [dry-run] Mail an {', '.join(empfaenger)}: {subject}")
        return
    api("POST", f"/users/{urllib.parse.quote(SENDER)}/sendMail", {
        "message": {
            "subject": subject,
            "body": {"contentType": "HTML", "content": html},
            "toRecipients": [{"emailAddress": {"address": a}} for a in empfaenger],
        },
        "saveToSentItems": True,
    })


# --------------------------------------------------------------------------
# Hilfsfunktionen
# --------------------------------------------------------------------------

def datum(wert):
    """SharePoint-Datum -> date (oder None)."""
    if not wert:
        return None
    try:
        return datetime.datetime.fromisoformat(str(wert).replace("Z", "+00:00")).date()
    except ValueError:
        return None


def tage_bis(wert):
    d = datum(wert)
    return None if d is None else (d - HEUTE).days


def link_zu(entity, item_id, ansicht):
    """Direktlink auf einen Eintrag (öffnet in der App den passenden Dialog)."""
    return f"{APP_URL}?ansicht={ansicht}&eintrag={entity}:{item_id}"


def esc(wert):
    """Text aus SharePoint für eine HTML-Mail – escapt, auch Anführungszeichen.

    Titel, Namen und Status kommen aus Listen, in die viele schreiben können,
    und bei Betroffenenanfragen von außen. Roh eingesetzt ließe sich damit HTML
    und ein fremder Link in eine Mail vom offiziellen Absender schmuggeln."""
    return _html_escape("" if wert is None else str(wert), quote=True)


def verlinkt(text, link):
    return f"<a href='{esc(link)}' style='color:#17509E'>{esc(text)}</a>"


def rahmen(inhalt, titel, link=None):
    knopf = "Eintrag im Compliance-Cockpit öffnen" if link else "Compliance-Cockpit öffnen"
    return (f"<div style='font-family:Segoe UI,Arial,sans-serif;color:#424241'>"
            f"<h2 style='color:#1A2644'>{esc(titel)}</h2>{inhalt}"
            f"<p style='margin-top:24px'><a href='{esc(link or APP_URL)}' "
            f"style='background:#17509E;color:#fff;padding:9px 18px;border-radius:6px;"
            f"text-decoration:none'>{knopf}</a></p>"
            f"<p style='color:#6d7d8e;font-size:12px'>Automatische Nachricht des DIHAG "
            f"Compliance-Cockpits.</p></div>")


def load_konfig():
    standard = {
        "adminEmails": [], "dsbEmail": "", "cisoEmail": "",
        "erinnerungTageVorher": 14, "eskalationTageNach": 7,
        "erinnerungenAktiv": True, "organisation": "DIHAG Foundry Group",
    }
    try:
        for it in all_items(L_KONFIG):
            f = it.get("fields", {})
            if f.get("Title") == "Allgemein" and f.get("WertJson"):
                standard.update(json.loads(f["WertJson"]))
                break
    except Exception as e:
        print(f"WARN Konfiguration nicht lesbar: {e}", file=sys.stderr)
    return standard


# --------------------------------------------------------------------------
# 1. Datenschutz: VVT- und AV-Vertragspruefungen
# --------------------------------------------------------------------------

def run_datenschutz(k):
    dsb = (k.get("dsbEmail") or "").strip()
    if not dsb:
        print("Datenschutz: kein DSB hinterlegt – übersprungen")
        return
    vorher = int(k.get("erinnerungTageVorher") or 14)
    zeilen = []

    for it in all_items(L_VVT):
        f = it["fields"]
        rest = tage_bis(f.get("NaechstePruefung"))
        if rest is not None and rest <= vorher:
            zeilen.append(f"<li>VVT: <b>{verlinkt(f.get('Title'), link_zu('vvt', it['id'], 'datenschutz'))}</b> – Prüfung "
                          f"{'überfällig' if rest < 0 else 'fällig in %d Tagen' % rest}</li>")

    for it in all_items(L_AVV):
        f = it["fields"]
        rest = tage_bis(f.get("NaechstePruefung"))
        ablauf = tage_bis(f.get("Ablauf"))
        if rest is not None and rest <= vorher:
            zeilen.append(f"<li>AV-Vertrag: <b>{verlinkt(f.get('Title'), link_zu('avv', it['id'], 'datenschutz'))}</b> – Prüfung "
                          f"{'überfällig' if rest < 0 else 'fällig in %d Tagen' % rest}</li>")
        if ablauf is not None and 0 <= ablauf <= 60:
            zeilen.append(f"<li>AV-Vertrag: <b>{verlinkt(f.get('Title'), link_zu('avv', it['id'], 'datenschutz'))}</b> – Vertragsende in {ablauf} Tagen</li>")

    if zeilen:
        send_mail(dsb, f"Datenschutz: {len(zeilen)} anstehende Prüfung(en)",
                  rahmen(f"<ul>{''.join(zeilen)}</ul>", "Anstehende Datenschutzprüfungen"))
    print(f"Datenschutz: {len(zeilen)} Hinweise an den DSB")


# --------------------------------------------------------------------------
# 2. Betroffenenanfragen: Antwortfrist nach Art. 12 Abs. 3 DSGVO
# --------------------------------------------------------------------------

def run_anfragen(k):
    dsb = (k.get("dsbEmail") or "").strip()
    eskalation = [dsb, k.get("cisoEmail")] + list(k.get("adminEmails") or [])
    gemeldet = 0
    for it in items_oder_leer(L_ANFRAGEN):
        f = it["fields"]
        if f.get("Status") in ("Beantwortet", "Abgeschlossen"):
            continue
        rest = tage_bis(f.get("Frist"))
        if rest is None or rest > 7:
            continue
        # Stufen: 7 Tage vorher, 2 Tage vorher, überfällig – je Stufe genau eine Mail.
        stufe = "ueberfaellig" if rest < 0 else ("2 Tage" if rest <= 2 else "7 Tage")
        if str(f.get("Erinnert") or "") == stufe:
            continue
        titel = f.get("Title", "")
        art = f.get("Art", "")
        lage = (f"seit {abs(rest)} Tagen überfällig" if rest < 0
                else "heute fällig" if rest == 0 else f"fällig in {rest} Tagen")
        hinweise = []
        if f.get("Identitaet") != "Geprüft":
            hinweise.append("Die Identität der Person ist noch nicht geprüft.")
        if f.get("Verlaengert") != "Ja" and rest >= 0:
            hinweise.append("Ist die Frist nicht zu halten, kann sie um zwei Monate verlängert werden. "
                            "Das muss der Person aber innerhalb des ersten Monats mitgeteilt werden.")
        empfaenger = eskalation if rest < 0 else [f.get("Verantwortlich"), dsb]
        try:
            send_mail(empfaenger, f"Betroffenenanfrage {titel} ({art}) {lage}",
                      rahmen(f"<p>Die Betroffenenanfrage <b>{esc(titel)}</b> ({esc(art)}) von "
                             f"<b>{esc(f.get('PersonName', ''))}</b> ist <b>{lage}</b>. "
                             f"Eingang {esc(str(f.get('Eingang', ''))[:10])}, Frist {esc(str(f.get('Frist', ''))[:10])}.</p>"
                             + "".join(f"<p>{h}</p>" for h in hinweise) +
                             f"<p>Status: {esc(f.get('Status', '–'))}</p>",
                             "Antwortfrist einer Betroffenenanfrage",
                             link_zu("anfragen", it["id"], "datenschutz")))
            patch_fields(L_ANFRAGEN, it["id"], {"Erinnert": stufe})
            gemeldet += 1
        except Exception as e:
            print(f"WARN Anfrage {titel}: {e}", file=sys.stderr)
    print(f"Betroffenenanfragen: {gemeldet} Fristhinweise")


# --------------------------------------------------------------------------
# 3. Datenschutz-Wochenbericht (montags)
# --------------------------------------------------------------------------

def run_wochenbericht(k):
    if HEUTE.weekday() != 0:
        return
    ziele = [k.get("dsbEmail"), k.get("cisoEmail")] + list(k.get("adminEmails") or [])
    vvt = [i["fields"] for i in items_oder_leer(L_VVT)]
    avv = [i["fields"] for i in items_oder_leer(L_AVV)]
    tom = [i["fields"] for i in items_oder_leer(L_TOM)]
    anfragen = items_oder_leer(L_ANFRAGEN)

    offene_anfragen = [i for i in anfragen if i["fields"].get("Status") not in ("Beantwortet", "Abgeschlossen")]
    knappe = [i for i in offene_anfragen
              if tage_bis(i["fields"].get("Frist")) is not None and tage_bis(i["fields"].get("Frist")) <= 7]
    vvt_faellig = [v for v in vvt if tage_bis(v.get("NaechstePruefung")) is not None and tage_bis(v.get("NaechstePruefung")) <= 30]
    avv_faellig = [a for a in avv if a.get("Status") != "Gekündigt"
                   and tage_bis(a.get("NaechstePruefung")) is not None and tage_bis(a.get("NaechstePruefung")) <= 30]

    html = (f"<table cellpadding='6' style='border-collapse:collapse'>"
            f"<tr><td>Offene Betroffenenanfragen</td><td><b>{len(offene_anfragen)}</b>, "
            f"davon {len(knappe)} mit Frist in 7 Tagen oder überfällig</td></tr>"
            f"<tr><td>Verarbeitungstätigkeiten</td><td><b>{len(vvt)}</b>, {len(vvt_faellig)} Prüfung(en) in 30 Tagen fällig</td></tr>"
            f"<tr><td>Auftragsverarbeiter</td><td><b>{len([a for a in avv if a.get('Status') == 'Aktiv'])}</b> aktiv, "
            f"{len(avv_faellig)} Prüfung(en) in 30 Tagen fällig</td></tr>"
            f"<tr><td>TOM umgesetzt</td><td><b>{len([x for x in tom if x.get('Status') == 'Umgesetzt'])}</b> von {len(tom)}</td></tr>"
            f"</table>")
    if knappe:
        html += ("<h3>Anfragen mit knapper Frist</h3><ul>" + "".join(
            f"<li>{verlinkt(i['fields'].get('Title'), link_zu('anfragen', i['id'], 'datenschutz'))} "
            f"({esc(i['fields'].get('Art', ''))}), Frist {esc(str(i['fields'].get('Frist', ''))[:10])}</li>" for i in knappe[:20]) + "</ul>")
    html += "<p style='color:#6d7d8e'>ISMS-Kennzahlen (SoA, Risiken, Maßnahmen) meldet das RMS.</p>"

    send_mail(ziele, f"Datenschutz-Wochenbericht {HEUTE.strftime('%d.%m.%Y')}",
              rahmen(html, f"Datenschutz-Wochenbericht {k.get('organisation','')}"))
    print("Wochenbericht versendet")


# --------------------------------------------------------------------------
# 4. PIM-Aktivierungen sichern (Anlage 3 Par. 9)
# --------------------------------------------------------------------------

# Gleiche Zwecke und Stichworte wie zweckAus() in js/pim.js.
PIM_ZWECKE = [
    "Aufrechterhaltung der IT-Sicherheit",
    "Erkennung und Bearbeitung von Sicherheitsvorfällen",
    "Administration und technischer Support",
    "Fehleranalyse und Fehlerbehebung",
    "Wiederherstellung von Systemen und Daten",
    "Prüfung von Berechtigungen",
    "Datenschutz- und Compliancekontrollen",
    "Revision",
    "Erfüllung gesetzlicher oder behördlicher Pflichten",
    "Zulässige Beweissicherung",
]
PIM_STICHWORTE = [
    (("vorfall", "incident", "angriff", "phishing", "kompromitt"), 1),
    (("wiederherstell", "restore", "backup"), 4),
    (("fehler", "störung", "stoerung", "problem"), 3),
    (("berechtigung", "access review", "rezertifiz"), 5),
    (("datenschutz", "compliance", "dsgvo"), 6),
    (("revision", "audit"), 7),
    (("behörd", "behoerd", "gesetz", "gericht"), 8),
    (("beweis", "ediscovery", "sicherung von"), 9),
    (("support", "administration", "einricht", "konfigur", "änderung", "aenderung"), 2),
    (("sicherheit", "security"), 0),
]


def zweck_aus(text):
    t = str(text or "").strip()
    if t.startswith("[") and "]" in t:
        kopf = t[1:t.index("]")].strip().lower()
        for z in PIM_ZWECKE:
            if z.lower() == kopf:
                return z
    s = t.lower()
    for worte, idx in PIM_STICHWORTE:
        if any(w in s for w in worte):
            return PIM_ZWECKE[idx]
    return "nicht zugeordnet"


def pim_antraege():
    basis = "/roleManagement/directory/roleAssignmentScheduleRequests"
    for url in (basis + "?$expand=principal,roleDefinition", basis):
        try:
            out = []
            while url:
                d = api("GET", url)
                out += d.get("value", [])
                url = d.get("@odata.nextLink")
            return out
        except RuntimeError as e:
            if "-> 400" not in str(e):
                raise
    return []


def run_pim(k):
    try:
        vorhanden = {i["fields"].get("Title"): i for i in all_items(L_PIM)}
    except RuntimeError as e:
        if "-> 404" in str(e):
            print(f"PIM: Liste {L_PIM} existiert noch nicht, übersprungen.")
            return
        raise
    try:
        antraege = pim_antraege()
    except RuntimeError as e:
        if "-> 401" in str(e) or "-> 403" in str(e):
            print("PIM: keine Berechtigung (Anwendungsberechtigung RoleAssignmentSchedule.Read.Directory "
                  "fehlt oder keine PIM-Lizenz), übersprungen.")
            return
        raise
    neu = aktualisiert = 0
    for x in antraege:
        if x.get("action") != "selfActivate":
            continue
        p = x.get("principal") or {}
        rd = x.get("roleDefinition") or {}
        ablauf = (x.get("scheduleInfo") or {}).get("expiration") or {}
        ticket = (x.get("ticketInfo") or {}).get("ticketNumber") or ""
        felder = {
            "Title": x["id"],
            "Rolle": rd.get("displayName") or x.get("roleDefinitionId", ""),
            "RolleId": x.get("roleDefinitionId", ""),
            "Konto": p.get("userPrincipalName") or p.get("displayName") or x.get("principalId", ""),
            "Zeit": x.get("createdDateTime", ""),
            "Dauer": ablauf.get("duration") or "",
            "Zweck": zweck_aus(x.get("justification")),
            "Begruendung": x.get("justification") or "",
            "Ticket": ticket,
            "Status": x.get("status") or "",
        }
        alt = vorhanden.get(x["id"])
        try:
            if not alt:
                create_item(L_PIM, felder)
                neu += 1
            elif (alt["fields"].get("Status") or "") != felder["Status"]:
                patch_fields(L_PIM, alt["id"], {"Status": felder["Status"]})
                aktualisiert += 1
        except Exception as e:
            print(f"WARN PIM-Antrag {x['id']}: {e}", file=sys.stderr)
    print(f"PIM: {neu} Aktivierungen neu gesichert, {aktualisiert} aktualisiert")


def rollenkatalog():
    """Rollenkatalog der Anlage 3 (Template-ID -> Name, Hoechstzahl) aus js/pim.js.

    Die Datei ist die einzige Quelle; der Cron liegt im selben Repository und
    liest sie, statt die Liste ein zweites Mal zu fuehren."""
    pfad = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "js", "pim.js")
    with open(pfad, encoding="utf-8") as f:
        quelltext = f.read()
    katalog = {}
    muster = r'[{] id: "([0-9a-f-]{36})", kat: "[^"]+", name: "([^"]+)", p: (?:true|false), max: ([0-9]+)'
    for m in re.finditer(muster, quelltext):
        katalog[m.group(1)] = (m.group(2), int(m.group(3)))
    return katalog


def aktive_zuweisungen():
    """Alle gerade wirksamen Zuweisungen (dauerhaft oder aktiviert) samt Konto.

    Ohne das Konto (expand) lassen sich Personen nicht von Dienstprinzipalen und
    Gruppen trennen; dann wird nichts gezaehlt, statt falsch zu melden."""
    url = "/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal"
    out = []
    while url:
        d = api("GET", url)
        out += d.get("value", [])
        url = d.get("@odata.nextLink")
    return out


def run_hoechstzahlen(k):
    """Anlage 3 Par. 11: Wird eine Ueberschreitung der Hoechstzahlen festgestellt,
    erfolgt eine automatisierte Benachrichtigung an IT-Leitung bzw. ISB.

    Gezaehlt werden nach Par. 2.3 die gleichzeitig aktiven personenbezogenen
    Rolleninhaber (dauerhaft oder gerade aktiviert). Nicht gezaehlt werden nur
    berechtigte Personen, Notfallkonten, technische Konten, Dienstprinzipale und
    verwaltete Identitaeten. Die Auswertung liest nur die Angaben des
    Rollenregisters (Konto, Rolle, Art) und verarbeitet keine Anmelde- oder
    Aktivitaetsdaten; die Mail nennt Rollen und Zahlen, keine Namen."""
    katalog = rollenkatalog()
    if not katalog:
        print("Hoechstzahlen: Rollenkatalog in js/pim.js nicht lesbar, uebersprungen.")
        return
    try:
        zuweisungen = aktive_zuweisungen()
    except RuntimeError as e:
        if "-> 400" in str(e) or "-> 401" in str(e) or "-> 403" in str(e):
            print("Hoechstzahlen: Zuweisungen samt Konto nicht lesbar (RoleAssignmentSchedule.Read.Directory "
                  "und Directory.Read.All), uebersprungen.")
            return
        raise

    # Konten, die nicht mitzaehlen: laut Rollenregister technisch oder Notfallkonto,
    # laut Einstellung Notfallkonto.
    ausgenommen = set()
    for i in items_oder_leer(L_REGISTER):
        f = i.get("fields", {})
        if f.get("Kontoart") in ("Technisch", "Notfallkonto"):
            ausgenommen.add(str(f.get("Title") or "").split("|")[0].lower())
    notfall = {str(a).strip().lower() for a in ((k.get("pim") or {}).get("notfallkonten") or [])}

    halter = {}
    for z in zuweisungen:
        rolle = z.get("roleDefinitionId")
        if rolle not in katalog:
            continue
        p = z.get("principal") or {}
        art = str(p.get("@odata.type") or "").lower()
        # Dienstprinzipale und Gruppen selbst zaehlen nicht; Mitglieder einer Gruppe
        # erscheinen als eigene Zuweisung je Person.
        if art and not art.endswith(".user"):
            continue
        pid = str(z.get("principalId") or "").lower()
        upn = str(p.get("userPrincipalName") or "").lower()
        if pid in ausgenommen or (upn and (upn in notfall or upn in ausgenommen)):
            continue
        halter.setdefault(rolle, set()).add(pid)

    zu_viele = []
    for rolle, personen in halter.items():
        name, hoechst = katalog[rolle]
        if len(personen) > hoechst:
            zu_viele.append((name, len(personen), hoechst))
    zu_viele.sort()
    signatur = ";".join(f"{n}:{a}/{m}" for n, a, m in zu_viele)

    # Nur bei Aenderung erneut melden, damit keine taegliche Mail entsteht.
    alt_item = None
    for i in items_oder_leer(L_KONFIG):
        if i.get("fields", {}).get("Title") == KONFIG_HOECHSTZAHL:
            alt_item = i
            break
    alt_signatur = ""
    if alt_item:
        try:
            alt_signatur = json.loads(alt_item["fields"].get("WertJson") or "{}").get("signatur", "")
        except ValueError:
            alt_signatur = ""
    if signatur == alt_signatur:
        print(f"Hoechstzahlen: {len(zu_viele)} Ueberschreitung(en), unveraendert seit der letzten Meldung.")
        return

    if zu_viele:
        ziel = (k.get("pim") or {}).get("verantwortlich") or k.get("cisoEmail")
        if not ziel:
            print("Hoechstzahlen: Ueberschreitung festgestellt, aber kein Verantwortlicher in den Einstellungen "
                  "(Rollen- und Berechtigungskonzept) eingetragen.", file=sys.stderr)
            return
        zeilen = "".join(
            f"<tr><td>{esc(n)}</td><td style='text-align:right'><b>{a}</b></td><td style='text-align:right'>{m}</td></tr>"
            for n, a, m in zu_viele)
        html = rahmen(
            "<p>Bei folgenden Rollen ist die Höchstzahl der gleichzeitig aktiven personenbezogenen Rolleninhaber "
            "nach Anlage 3 § 2.3 und § 3 überschritten. Gezählt werden dauerhaft zugewiesene und gerade aktivierte "
            "Personen, nicht Notfallkonten, technische Identitäten und nur berechtigte Personen.</p>"
            "<table cellpadding='6' style='border-collapse:collapse'>"
            "<tr><th align='left'>Rolle</th><th>aktiv</th><th>Höchstzahl</th></tr>" + zeilen + "</table>"
            "<p>Die Meldung nennt keine Namen. Wer die Rolle innehat, steht im Compliance-Cockpit unter "
            "„Admin-Rollen“.</p>", "Höchstzahl bei Administratorrollen überschritten",
            APP_URL + "?ansicht=rollen")
        send_mail(ziel, f"Anlage 3: Höchstzahl bei {len(zu_viele)} Administratorrolle(n) überschritten", html)
        print(f"Hoechstzahlen: {len(zu_viele)} Ueberschreitung(en) gemeldet an {ziel}.")
    else:
        print("Hoechstzahlen: keine Ueberschreitung mehr.")

    wert = json.dumps({"signatur": signatur, "stand": HEUTE.isoformat()})
    if alt_item:
        patch_fields(L_KONFIG, alt_item["id"], {"WertJson": wert})
    else:
        create_item(L_KONFIG, {"Title": KONFIG_HOECHSTZAHL, "WertJson": wert})


# --------------------------------------------------------------------------
# 6. Admin-Protokoll: Aenderungen der Administratoren im Entra-Verzeichnis
# --------------------------------------------------------------------------

def admin_konten():
    """Konten, die als Administrator handeln: Personen mit gerade wirksamer Rolle
    (dauerhaft oder aktiviert) und alle, die in den letzten 30 Tagen eine Rolle
    ueber PIM aktiviert haben. Ergebnis: {principalId: Konto}. Nur lesend."""
    konten = {}
    try:
        for z in aktive_zuweisungen():
            p = z.get("principal") or {}
            if str(p.get("@odata.type") or "").lower().endswith(".user") and z.get("principalId"):
                konten[z["principalId"]] = p.get("userPrincipalName") or z["principalId"]
    except RuntimeError as e:
        if not any(c in str(e) for c in ("-> 400", "-> 401", "-> 403")):
            raise
    try:
        for x in pim_antraege():
            if x.get("action") == "selfActivate" and x.get("principalId") and x["principalId"] not in konten:
                p = x.get("principal") or {}
                konten[x["principalId"]] = p.get("userPrincipalName") or p.get("displayName") or x["principalId"]
    except RuntimeError as e:
        if not any(c in str(e) for c in ("-> 401", "-> 403")):
            raise
    return konten


def protokoll_felder(a, konto=""):
    """Ein Ereignis des Verzeichnisprotokolls als Zeile der Liste. Ohne IP-Adresse und
    ohne geaenderte Werte; Verzeichnis-, Anfrage- und leere Ziele sind Rauschen.
    Ereignisse ohne Benutzerangabe (Dienste, die im Namen eines Kontos lesen) -> None."""
    u = (a.get("initiatedBy") or {}).get("user") or {}
    if not u.get("id") and not u.get("userPrincipalName"):
        return None
    ziele = []
    for t in a.get("targetResources") or []:
        name = t.get("displayName") or t.get("userPrincipalName") or ""
        art = t.get("type") or ""
        if not name or art.lower() in ("directory", "other", "request"):
            continue
        s = f"{name} ({art})" if art else name
        if s not in ziele:
            ziele.append(s)
    return {
        "Title": a.get("id", ""),
        "Zeit": a.get("activityDateTime") or "",
        "Konto": u.get("userPrincipalName") or konto or u.get("displayName") or u.get("id") or "",
        "Kategorie": a.get("category") or "",
        "Aktivitaet": a.get("activityDisplayName") or "",
        "Dienst": a.get("loggedByService") or "",
        "Ziel": "; ".join(ziele[:4])[:250],
        "Ergebnis": a.get("result") or "",
        "Hinweis": str(a.get("resultReason") or "")[:250],
    }


def protokoll_vorhanden():
    """Titel und Zeit der schon gesicherten Ereignisse (nur diese Felder, die Liste waechst)."""
    out, url = [], f"/sites/{SITE_ID}/lists/{L_ADMINPROTOKOLL}/items?expand=fields(select=Title,Zeit,Konto)&$top=999"
    while url:
        d = api("GET", url)
        out += [i.get("fields", {}) for i in d.get("value", [])]
        url = d.get("@odata.nextLink")
    return out


def run_adminprotokoll(k):
    """Sichert die Aenderungen, die Konten mit Admin-Rollen im Verzeichnis ausgeloest haben.

    Entra haelt das Verzeichnisprotokoll nur 30 Tage. Je Konto wird ab dem juengsten
    gesicherten Eintrag gelesen (zwei Tage Ueberlappung gegen verspaetete Ereignisse),
    ein neues Konto ab 30 Tagen. Bereits gesicherte Ereignisse werden an der ID erkannt.
    Gesichert werden keine Anmeldungen, keine IP-Adressen und keine geaenderten Werte."""
    try:
        vorhanden = protokoll_vorhanden()
    except RuntimeError as e:
        if "-> 404" in str(e):
            print(f"Admin-Protokoll: Liste {L_ADMINPROTOKOLL} existiert noch nicht, uebersprungen.")
            return
        raise
    try:
        konten = admin_konten()
    except RuntimeError as e:
        print(f"Admin-Protokoll: Konten mit Admin-Rollen nicht lesbar ({str(e)[:120]}), uebersprungen.")
        return
    if not konten:
        print("Admin-Protokoll: keine Konten mit Admin-Rollen gefunden, uebersprungen.")
        return

    titel = {v.get("Title") for v in vorhanden}
    juengste = {}
    for v in vorhanden:
        konto = str(v.get("Konto") or "").lower()
        if v.get("Zeit") and v["Zeit"] > juengste.get(konto, ""):
            juengste[konto] = v["Zeit"]

    tag = datetime.timedelta(days=1)
    neu = []
    for pid, konto in konten.items():
        ab = NOW - 30 * tag
        letzte = juengste.get(str(konto).lower())
        if letzte:
            try:
                ab = max(ab, datetime.datetime.fromisoformat(letzte.replace("Z", "+00:00")) - 2 * tag)
            except ValueError:
                pass
        filt = urllib.parse.quote(
            f"initiatedBy/user/id eq '{pid}' and activityDateTime ge {ab.strftime('%Y-%m-%dT%H:%M:%SZ')}", safe="")
        url, gelesen = f"/auditLogs/directoryAudits?$filter={filt}&$top=500", 0
        try:
            while url and gelesen < 20000:
                d = api("GET", url)
                for a in d.get("value", []):
                    gelesen += 1
                    zeile = protokoll_felder(a, konto) if a.get("id") and a["id"] not in titel else None
                    if zeile:
                        titel.add(a["id"])
                        neu.append(zeile)
                url = d.get("@odata.nextLink")
        except RuntimeError as e:
            if "-> 401" in str(e) or "-> 403" in str(e):
                print("Admin-Protokoll: keine Berechtigung (Anwendungsberechtigung AuditLog.Read.All fehlt), "
                      "uebersprungen.")
                return
            print(f"WARN Admin-Protokoll fuer ein Konto: {e}", file=sys.stderr)

    if DRY_RUN:
        print(f"Admin-Protokoll: {len(neu)} neue Ereignisse von {len(konten)} Konten wuerden gesichert.")
        for f in neu[:5]:
            print(f"  [dry-run] {f['Zeit']} | {f['Aktivitaet']} | {f['Ziel']}")
        return
    gesichert = 0
    for f in neu:
        try:
            create_item(L_ADMINPROTOKOLL, f)
            gesichert += 1
        except Exception as e:
            print(f"WARN Admin-Protokoll {f['Title']}: {e}", file=sys.stderr)
    print(f"Admin-Protokoll: {gesichert} neue Ereignisse von {len(konten)} Konten gesichert.")


# --------------------------------------------------------------------------
# 7. Pruefprotokolle: Zugriffe der Administratoren aus dem einheitlichen
#    Ueberwachungsprotokoll (Postfaecher, OneDrive, Exchange, SharePoint, Purview)
# --------------------------------------------------------------------------

AUDIT_TAGE = 7
AUDIT_OP_DE = {
    "MailItemsAccessed": "E-Mails gelesen", "Create": "Element erstellt", "Update": "Element geändert",
    "SoftDelete": "Element gelöscht", "HardDelete": "Element endgültig gelöscht",
    "MoveToDeletedItems": "Element in Gelöschte Elemente verschoben", "Send": "E-Mail gesendet",
    "SendAs": "Senden als", "SendOnBehalf": "Senden im Auftrag", "MailboxLogin": "Postfachanmeldung",
    "Copy": "Element kopiert", "Move": "Element verschoben", "FileAccessed": "Datei geöffnet",
    "FilePreviewed": "Datei angezeigt", "FileDownloaded": "Datei heruntergeladen", "FileModified": "Datei geändert",
    "FileDeleted": "Datei gelöscht", "FileUploaded": "Datei hochgeladen", "SharingSet": "Freigabe gesetzt",
    "AddedToGroup": "zu Gruppe hinzugefügt",
}
AUDIT_POSTFACH = ("exchangeitem", "exchangeitemaggregated", "exchangeitemgroup")
AUDIT_SP_ADMIN = ("SiteCollectionAdminAdded", "SiteCollectionAdminRemoved", "SharingPolicyChanged",
                  "SiteDeleted", "SiteCollectionCreated")


def _ohne_zeichen(s):
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


def audit_pruefzeile(rec, erlaubt):
    """Ein Datensatz des Ueberwachungsprotokolls als Zeile der Liste (gleiche Auswertung wie
    auditPruefZeile in js/pim.js). None, wenn er fuer die Pruefung unwichtig ist."""
    d = rec.get("auditData") or {}
    typ = str(rec.get("auditLogRecordType") or d.get("RecordType") or "").lower()
    op = rec.get("operation") or d.get("Operation") or ""
    konto = rec.get("userPrincipalName") or d.get("UserId") or ""
    zeit = rec.get("createdDateTime") or d.get("CreationTime") or ""
    if not konto or not op or not zeit:
        return None
    kl = str(konto).lower()
    if erlaubt is not None and kl not in erlaubt:
        return None
    tag = str(zeit)[:10]
    status = str(d.get("ResultStatus") or "").lower()
    if not status or status in ("true", "success", "succeeded", "partiallysucceeded"):
        ergebnis = "success"
    elif status in ("false", "failed", "failure"):
        ergebnis = "failure"
    else:
        ergebnis = status
    bezeichnung = f"{AUDIT_OP_DE[op]} ({op})" if op in AUDIT_OP_DE else op
    parameter = " ".join(
        f"{p.get('Name')}={p.get('Value')}" for p in (d.get("Parameters") or [])
        if p and not re.search(r"pass|secret|credential|token", str(p.get("Name") or ""), re.I))[:250]

    def einzeln(kategorie, dienst, ziel, hinweis):
        return {"Title": (rec.get("id") or f"{kl}|{zeit}|{op}")[:250], "Zeit": zeit, "Konto": konto,
                "Kategorie": kategorie, "Aktivitaet": op, "Dienst": dienst, "Ziel": str(ziel or "")[:250],
                "Ergebnis": ergebnis, "Hinweis": str(hinweis or "")[:250], "Anzahl": 1}

    def gesamt(schluessel, kategorie, dienst, ziel, hinweis, anzahl):
        return {"Title": schluessel[:250], "Zeit": zeit, "Konto": konto, "Kategorie": kategorie,
                "Aktivitaet": bezeichnung, "Dienst": dienst, "Ziel": str(ziel)[:250], "Ergebnis": ergebnis,
                "Hinweis": hinweis, "Anzahl": anzahl}

    if typ == "exchangeadmin":
        return einzeln("Exchange-Verwaltung", "Exchange", d.get("ObjectId") or rec.get("objectId"), parameter)
    if typ in AUDIT_POSTFACH:
        besitzer = str(d.get("MailboxOwnerUPN") or "").lower()
        if not besitzer or besitzer == kl:
            return None
        lt = str(d.get("LogonType") if d.get("LogonType") is not None else "").lower()
        als = "als Administrator" if lt in ("1", "admin") else "als Delegierter" if lt in ("2", "delegate") else ""
        affected = d.get("AffectedItems")
        try:
            anzahl = int(d.get("OperationCount") or 0)
        except (TypeError, ValueError):
            anzahl = 0
        anzahl = anzahl or (len(affected) if isinstance(affected, list) else 0) or 1
        return gesamt(f"zug|{tag}|{kl}|{besitzer}|{op}|{lt}", "Postfachzugriff", "Exchange",
                      f"Postfach {besitzer}", als, anzahl)
    if op in AUDIT_SP_ADMIN:
        return einzeln("SharePoint-Verwaltung", "SharePoint", d.get("ObjectId") or d.get("SiteUrl"),
                       d.get("TargetUserOrGroupName"))
    od = re.search(r"-my\.sharepoint\.com/personal/([^/]+)", d.get("SiteUrl") or "", re.I)
    if od and _ohne_zeichen(od.group(1)) != _ohne_zeichen(kl):
        return gesamt(f"od|{tag}|{kl}|{od.group(1).lower()}|{op}", "OneDrive-Zugriff", "OneDrive",
                      f"OneDrive {od.group(1)}", "", 1)
    if typ == "securitycompliancecentereopcmdlet" or "compliancesearch" in typ or "ediscovery" in typ:
        return einzeln("Compliance-Verwaltung", "Purview", d.get("ObjectId") or rec.get("objectId"), parameter)
    return None


def audit_aggregiere(zeilen):
    """Gleiche Title zusammenfassen: Anzahl addieren, juengste Zeit behalten."""
    nach = {}
    for z in zeilen:
        e = nach.get(z["Title"])
        if e is None:
            nach[z["Title"]] = dict(z)
        else:
            e["Anzahl"] += z["Anzahl"]
            if z["Zeit"] > e["Zeit"]:
                e["Zeit"] = z["Zeit"]
    return list(nach.values())


def audit_suche(upns):
    """Asynchrone Suche im einheitlichen Ueberwachungsprotokoll fuer die letzten AUDIT_TAGE Tage,
    liefert die Rohdatensaetze. Die API liegt je nach Mandant in beta oder v1.0."""
    von = (NOW - AUDIT_TAGE * datetime.timedelta(days=1)).strftime("%Y-%m-%dT00:00:00Z")
    bis = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"displayName": "Compliance-Cron " + NOW.strftime("%Y-%m-%dT%H:%M:%S"),
            "filterStartDateTime": von, "filterEndDateTime": bis, "userPrincipalNameFilters": upns}
    basis = None
    for version in ("beta", "v1.0"):
        try:
            auftrag = api("POST", f"https://graph.microsoft.com/{version}/security/auditLog/queries", body)
            basis = f"https://graph.microsoft.com/{version}/security/auditLog/queries"
            break
        except RuntimeError as e:
            if "-> 401" in str(e) or "-> 403" in str(e) or version == "v1.0":
                raise
    status = auftrag.get("status")
    for _ in range(90):
        if status == "succeeded":
            break
        if status in ("failed", "cancelled"):
            raise RuntimeError(f"Suche endete mit Status {status}")
        time.sleep(10)
        status = api("GET", f"{basis}/{auftrag['id']}").get("status")
    else:
        raise RuntimeError("Suche nach 15 Minuten nicht fertig")
    roh, url = [], f"{basis}/{auftrag['id']}/records?$top=1000"
    while url and len(roh) < 100000:
        d = api("GET", url)
        roh += d.get("value", [])
        url = d.get("@odata.nextLink")
    return roh


def run_auditprotokoll(k):
    """Sichert Zugriffe der Administratoren auf fremde Postfaecher und OneDrives sowie ihre
    Exchange-, SharePoint- und Compliance-Verwaltung aus dem einheitlichen Ueberwachungsprotokoll
    (das haelt je nach Lizenz 180 Tage oder laenger). Zugriffe werden je Tag, Konto, Objekt und
    Vorgang zusammengefasst (Anzahl). Braucht die Anwendungsberechtigung AuditLogsQuery.Read.All;
    ohne sie und ohne die Spalte Anzahl in der Liste wird uebersprungen."""
    try:
        d = api("GET", f"/sites/{SITE_ID}/lists/{L_ADMINPROTOKOLL}/columns?$select=name&$top=200")
    except RuntimeError as e:
        if "-> 404" in str(e):
            print(f"Pruefprotokolle: Liste {L_ADMINPROTOKOLL} existiert noch nicht, uebersprungen.")
            return
        raise
    if not any(c.get("name") == "Anzahl" for c in d.get("value", [])):
        print(f"Pruefprotokolle: in {L_ADMINPROTOKOLL} fehlt die Spalte Anzahl "
              "(App: Einstellungen, Listen pruefen / anlegen), uebersprungen.")
        return
    try:
        konten = admin_konten()
    except RuntimeError as e:
        print(f"Pruefprotokolle: Konten mit Admin-Rollen nicht lesbar ({str(e)[:120]}), uebersprungen.")
        return
    upns = sorted({str(v) for v in konten.values() if "@" in str(v)})
    if not upns:
        print("Pruefprotokolle: keine Konten mit Admin-Rollen gefunden, uebersprungen.")
        return
    try:
        roh = audit_suche(upns)
    except RuntimeError as e:
        if "-> 401" in str(e) or "-> 403" in str(e):
            print("Pruefprotokolle: keine Berechtigung (Anwendungsberechtigung AuditLogsQuery.Read.All fehlt), "
                  "uebersprungen.")
            return
        raise
    erlaubt = {u.lower() for u in upns}
    zeilen = audit_aggregiere([z for z in (audit_pruefzeile(r, erlaubt) for r in roh) if z])

    vorhanden, url = {}, f"/sites/{SITE_ID}/lists/{L_ADMINPROTOKOLL}/items?expand=fields(select=Title,Anzahl)&$top=999"
    while url:
        d = api("GET", url)
        for i in d.get("value", []):
            vorhanden[(i.get("fields") or {}).get("Title")] = (i["id"], i.get("fields", {}).get("Anzahl"))
        url = d.get("@odata.nextLink")

    neu = aktualisiert = 0
    for z in zeilen:
        try:
            alt = vorhanden.get(z["Title"])
            if alt is None:
                create_item(L_ADMINPROTOKOLL, z)
                neu += 1
            elif z["Anzahl"] > (int(alt[1] or 0) or 1):
                patch_fields(L_ADMINPROTOKOLL, alt[0], {"Anzahl": z["Anzahl"], "Zeit": z["Zeit"]})
                aktualisiert += 1
        except Exception as e:
            print(f"WARN Pruefprotokolle {z['Title']}: {e}", file=sys.stderr)
    print(f"Pruefprotokolle: {len(roh)} Datensaetze von {len(upns)} Konten gelesen, "
          f"{neu} neue Eintraege, {aktualisiert} aktualisiert{' (dry-run)' if DRY_RUN else ''}.")


# --------------------------------------------------------------------------

def main():
    k = load_konfig()
    print(f"Compliance-Cron gestartet {NOW.isoformat()} (dry-run={DRY_RUN})")
    # Das Sichern der PIM-Aktivierungen und des Admin-Protokolls ist keine Erinnerung und läuft immer.
    for sicherung in (run_pim, run_adminprotokoll, run_auditprotokoll):
        try:
            sicherung(k)
        except Exception as e:
            print(f"WARN {sicherung.__name__}: {e}", file=sys.stderr)
    if not k.get("erinnerungenAktiv", True):
        print("Erinnerungen sind in den App-Einstellungen deaktiviert – nichts zu tun.")
        return
    for schritt in (run_datenschutz, run_anfragen, run_wochenbericht, run_hoechstzahlen):
        try:
            schritt(k)
        except Exception as e:
            print(f"WARN {schritt.__name__}: {e}", file=sys.stderr)
    print("Compliance-Cron fertig.")


if __name__ == "__main__":
    main()
