"use strict";

// Reiter „2FA“: Wer hat welches zweite Anmeldeverfahren registriert. Die Angaben
// je Person werden beim Öffnen aus Entra ID gelesen und nirgends gespeichert.
// Als Nachweis (A.8.5) sichert das Cockpit nur Zahlen ohne Namen.

// art: app = Authenticator oder Einmalcode, telefon = SMS oder Anruf,
// stark = phishingfest. Ohne art: zählt nicht als eigene Verfahrensgruppe.
const CC_MFA_VERFAHREN = {
  microsoftAuthenticatorPush:       { label: "Authenticator-App (bestätigen)", art: "app" },
  microsoftAuthenticatorPasswordless: { label: "Authenticator-App (ohne Kennwort)", art: "app" },
  softwareOneTimePasscode:          { label: "Einmalcode aus einer App", art: "app" },
  hardwareOneTimePasscode:          { label: "Einmalcode vom Hardware-Token", art: "app" },
  mobilePhone:                      { label: "Mobiltelefon (SMS oder Anruf)", art: "telefon" },
  alternateMobilePhone:             { label: "Zweites Mobiltelefon", art: "telefon" },
  officePhone:                      { label: "Bürotelefon (Anruf)", art: "telefon" },
  windowsHelloForBusiness:          { label: "Windows Hello for Business", art: "stark" },
  fido2SecurityKey:                 { label: "Sicherheitsschlüssel (FIDO2)", art: "stark" },
  passKeyDeviceBound:               { label: "Passkey (gerätegebunden)", art: "stark" },
  passKeyDeviceBoundAuthenticator:  { label: "Passkey in der Authenticator-App", art: "stark" },
  passKeyDeviceBoundWindowsHello:   { label: "Passkey in Windows Hello", art: "stark" },
  passKeySynced:                    { label: "Passkey (synchronisiert)", art: "stark" },
  macOsSecureEnclaveKey:            { label: "Passkey im Mac", art: "stark" },
  temporaryAccessPass:              { label: "Befristeter Zugangscode" },
  email:                            { label: "E-Mail (nur Kennwort zurücksetzen)" },
  securityQuestion:                 { label: "Sicherheitsfragen (nur Kennwort zurücksetzen)" }
};

// Bevorzugtes Verfahren laut Entra (userPreferredMethodForSecondaryAuthentication).
const CC_MFA_STANDARD = {
  push: "Authenticator-App", oath: "Einmalcode", sms: "SMS",
  voiceMobile: "Anruf aufs Mobiltelefon", voiceAlternateMobile: "Anruf aufs zweite Mobiltelefon",
  voiceOffice: "Anruf im Büro"
};

function mfaVerfahrenName(key) {
  return (CC_MFA_VERFAHREN[key] || {}).label || key;
}

// Registrierungsbericht und Kontodaten zu einer Zeile je Konto verbinden.
// „person“: aktives Mitglied mit Lizenz. Funktionspostfächer sind gesperrt oder
// ohne Lizenz und würden sonst als Personen ohne 2FA zählen.
function mfaZeilen(bericht, konten) {
  const nachId = new Map(konten.map(k => [k.id, k]));
  return bericht.map(r => {
    const k = nachId.get(r.id) || {};
    const upn = String(r.userPrincipalName || "").toLowerCase();
    const gast = String(r.userType || k.userType || "").toLowerCase() === "guest";
    const aktiv = k.accountEnabled === true;
    const lizenziert = !!(k.assignedLicenses && k.assignedLicenses.length);
    const verfahren = r.methodsRegistered || [];
    const arten = new Set(verfahren.map(v => (CC_MFA_VERFAHREN[v] || {}).art));
    const mfa = !!r.isMfaRegistered;
    return {
      id: r.id,
      name: r.userDisplayName || upn,
      konto: upn,
      gesellschaft: gast ? "Gäste" : (upn.split("@")[1] || ""),
      gast, aktiv, lizenziert,
      person: !gast && aktiv && lizenziert,
      admin: !!r.isAdmin,
      mfa,
      standard: CC_MFA_STANDARD[r.userPreferredMethodForSecondaryAuthentication] || "",
      verfahren,
      nurTelefon: mfa && arten.has("telefon") && !arten.has("app") && !arten.has("stark"),
      stark: arten.has("stark")
    };
  });
}

function mfaKennzahlen(zeilen) {
  const n = zeilen.length;
  const mit = zeilen.filter(z => z.mfa).length;
  return {
    n, mit, ohne: n - mit,
    anteil: n ? Math.round(mit / n * 100) : 0,
    nurTelefon: zeilen.filter(z => z.nurTelefon).length,
    stark: zeilen.filter(z => z.stark).length
  };
}

// Je Verfahren: wie viele haben es registriert, bei wie vielen ist es Standard.
function mfaJeVerfahren(zeilen) {
  const out = {};
  zeilen.forEach(z => z.verfahren.forEach(v => {
    (out[v] = out[v] || { key: v, name: mfaVerfahrenName(v), registriert: 0 }).registriert++;
  }));
  return Object.values(out).sort((a, b) => b.registriert - a.registriert || a.name.localeCompare(b.name, "de"));
}

function mfaJeStandard(zeilen) {
  const out = {};
  zeilen.filter(z => z.mfa).forEach(z => { const s = z.standard || "keine Vorgabe"; out[s] = (out[s] || 0) + 1; });
  return Object.entries(out).map(([name, anzahl]) => ({ name, anzahl })).sort((a, b) => b.anzahl - a.anzahl);
}

function mfaJeGesellschaft(zeilen) {
  const gruppen = {};
  zeilen.forEach(z => (gruppen[z.gesellschaft] = gruppen[z.gesellschaft] || []).push(z));
  return Object.entries(gruppen)
    .map(([name, liste]) => ({ name, ...mfaKennzahlen(liste) }))
    .sort((a, b) => b.n - a.n || a.name.localeCompare(b.name, "de"));
}

// Text für den Nachweis: nur Zahlen.
function mfaText(k) {
  return `2FA registriert: ${k.mit} von ${k.n} aktiven Personen mit Lizenz (${k.anteil} %), ` +
    `${k.ohne} ohne; ${k.nurTelefon} nur per Telefon, ${k.stark} mit phishingfestem Verfahren`;
}

// ---------------------------------------------------------------------------
// Ansicht
// ---------------------------------------------------------------------------

let _mfaStand = null;   // { zeit, zeilen } – nur im Speicher dieses Browser-Tabs

async function mfaLaden(neu = false) {
  if (!neu && _mfaStand && Date.now() - _mfaStand.zeit < CC_CONFIG.cacheTtlMs) return _mfaStand;
  const { bericht, konten } = await Purview.mfaRegistrierung();
  _mfaStand = { zeit: Date.now(), zeilen: mfaZeilen(bericht, konten) };
  return _mfaStand;
}

async function renderMfa(el) {
  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <h2>Zwei-Faktor-Anmeldung (2FA)</h2>
        <div class="btn-reihe-klein">
          <button class="btn-ghost-dark" id="mfaNeu">Neu laden</button>
          <button class="btn-primary btn-small" id="mfaSichern" disabled>Zahlen als Nachweis sichern (A.8.5)</button>
        </div>
      </div>
      <p class="hint">Stand aus dem Registrierungsbericht von Entra ID. Registriert heißt nicht verlangt: Ob bei der
        Anmeldung ein zweiter Faktor gefordert wird, regelt der bedingte Zugriff (Microsoft 365 → Identität &amp;
        Zugriff). Die Angaben je Person werden nicht gespeichert, der Nachweis enthält nur Zahlen.</p>
      <div id="mfaInhalt">${ladeBox("Registrierungsbericht wird gelesen …")}</div>
    </div>`;
  const inhalt = el.querySelector("#mfaInhalt");
  const sichern = el.querySelector("#mfaSichern");
  el.querySelector("#mfaNeu").onclick = () => { _mfaStand = null; renderMfa(el); };

  let stand;
  try {
    stand = await mfaLaden();
  } catch (e) {
    inhalt.innerHTML = fehlerBox(e, "2FA-Bericht") + (e.status === 403 ? hinweisBox(
      `Zum Lesen braucht Ihr Konto eine Entra-Rolle wie <strong>Berichtleser</strong>, <strong>Sicherheitsleser</strong>
       oder <strong>Globaler Leser</strong>. Der Bericht setzt außerdem eine Entra-ID-P1-Lizenz im Mandanten voraus.`, "info") : "");
    return;
  }

  const personen = stand.zeilen.filter(z => z.person);
  const k = mfaKennzahlen(personen);

  sichern.disabled = false;
  sichern.onclick = async () => {
    sichern.disabled = true;
    try {
      const r = await CC_SIGNALE.mfa.laden();
      await sichereNachweis(annexControl("A.8.5"), r.text);
      toast("Zahlen mit heutigem Stichtag als Nachweis zu A.8.5 gesichert.");
    } catch (e) {
      toast("Sichern fehlgeschlagen: " + e.message, 7000);
    }
    sichern.disabled = false;
  };

  const gemerkt = filterLesen("mfa");
  const gesellschaften = mfaJeGesellschaft(personen);
  const verfahren = mfaJeVerfahren(personen);
  const auswahl = (wert, text, aktuell) => `<option value="${esc(wert)}"${wert === aktuell ? " selected" : ""}>${esc(text)}</option>`;

  inhalt.innerHTML = `
    <div class="stat-row">
      ${kachel("Personen", k.n, "aktiv, mit Lizenz")}
      ${kachel("Mit 2FA", k.mit, k.anteil + " %")}
      ${kachel("Ohne 2FA", k.ohne, "nichts registriert", k.ohne ? "warn" : "")}
      ${kachel("Nur per Telefon", k.nurTelefon, "SMS oder Anruf")}
      ${kachel("Phishingfest", k.stark, "Passkey, Schlüssel, Windows Hello")}
    </div>

    <h3>Je Gesellschaft</h3>
    <div id="mfaGes" class="mfa-uebersicht">${tabelleHtml(gesellschaften, [
      { key: "name", label: "Domäne" },
      { key: "n", label: "Personen" },
      { key: "mit", label: "Mit 2FA" },
      { key: "ohne", label: "Ohne 2FA" },
      { key: "anteil", label: "Anteil mit 2FA", render: z => z.anteil + " %" },
      { key: "nurTelefon", label: "Nur per Telefon" },
      { key: "stark", label: "Phishingfest" }
    ], { leer: "Keine Konten." })}</div>

    <h3 class="abschnitt">Registrierte Verfahren</h3>
    <p class="muted">Eine Person kann mehrere Verfahren haben.</p>
    <div id="mfaVerf" class="mfa-uebersicht">${tabelleHtml(verfahren, [
      { key: "name", label: "Verfahren" },
      { key: "registriert", label: "Personen" }
    ], { leer: "Kein Verfahren registriert." })}</div>

    <h3 class="abschnitt">Als Standard gewählt</h3>
    <div class="mfa-liste">${tabelleHtml(mfaJeStandard(personen), [
      { key: "name", label: "Verfahren" },
      { key: "anzahl", label: "Personen" }
    ], { leer: "Noch niemand mit 2FA." })}</div>

    <h3 class="abschnitt">Wer nutzt was</h3>
    <div class="filter-bar">
      <input type="search" id="mfaSuche" placeholder="Name oder Konto suchen …" value="${esc(gemerkt.q || "")}">
      <select id="mfaGesellschaft">${auswahl("", "Gesellschaft: alle", gemerkt.ges || "")}${
        mfaJeGesellschaft(stand.zeilen).map(g => auswahl(g.name, g.name, gemerkt.ges)).join("")}</select>
      <select id="mfaStatus">${[["", "2FA: alle"], ["ohne", "ohne 2FA"], ["mit", "mit 2FA"], ["telefon", "nur per Telefon"], ["stark", "phishingfest"]]
        .map(([w, t]) => auswahl(w, t, gemerkt.status || "")).join("")}</select>
      <select id="mfaVerfahren">${auswahl("", "Verfahren: alle", gemerkt.verf || "")}${
        mfaJeVerfahren(stand.zeilen).map(v => auswahl(v.key, v.name, gemerkt.verf)).join("")}</select>
      <label class="checkline"><input type="checkbox" id="mfaAlle"${gemerkt.alle ? " checked" : ""}> auch Gäste, gesperrte und Konten ohne Lizenz</label>
      <button class="btn-csv" id="mfaCsv">CSV</button>
    </div>
    <p class="muted" id="mfaAnzahl"></p>
    <div id="mfaTabelle" class="mfa-liste"></div>`;

  const feld = id => inhalt.querySelector("#" + id);
  const janein = w => w ? "Ja" : "Nein";
  const namen = z => z.verfahren.map(mfaVerfahrenName).join(", ");
  let zeilen = [];

  const zeige = () => {
    const f = { q: feld("mfaSuche").value, ges: feld("mfaGesellschaft").value, status: feld("mfaStatus").value,
      verf: feld("mfaVerfahren").value, alle: feld("mfaAlle").checked };
    filterSchreiben("mfa", f);
    const q = f.q.trim().toLowerCase();
    zeilen = stand.zeilen.filter(z =>
      (f.alle || z.person) &&
      (!f.ges || z.gesellschaft === f.ges) &&
      (!f.status || (f.status === "ohne" ? !z.mfa : f.status === "mit" ? z.mfa : f.status === "telefon" ? z.nurTelefon : z.stark)) &&
      (!f.verf || z.verfahren.includes(f.verf)) &&
      (!q || (z.name + " " + z.konto).toLowerCase().includes(q)))
      .sort((a, b) => Number(a.mfa) - Number(b.mfa) || a.name.localeCompare(b.name, "de"));
    feld("mfaAnzahl").textContent = zeilen.length === 1 ? "1 Konto" : `${zeilen.length} Konten`;
    feld("mfaTabelle").innerHTML = tabelleHtml(zeilen, [
      { key: "name", label: "Name", render: z => esc(z.name) + (z.admin ? ` <span class="status st-gray">Admin</span>` : "") +
          (z.aktiv ? "" : ` <span class="status st-gray">gesperrt</span>`) },
      { key: "konto", label: "Konto" },
      { key: "mfa", label: "2FA", render: z => `<span class="status ${z.mfa ? "st-green" : "st-red"}">${janein(z.mfa)}</span>` },
      { key: "standard", label: "Standard" },
      { key: "verfahren", label: "Registrierte Verfahren", render: z => esc(namen(z)) || `<span class="muted">–</span>` }
    ], { leer: "Keine Konten für diesen Filter." });
  };

  ["mfaSuche", "mfaGesellschaft", "mfaStatus", "mfaVerfahren", "mfaAlle"].forEach(id => {
    feld(id).oninput = zeige;
    feld(id).onchange = zeige;
  });
  // Ein Klick in den Übersichten setzt den passenden Filter der Liste.
  const uebernehme = (tabelle, liste, select, wert) => {
    inhalt.querySelectorAll(`#${tabelle} [data-idx]`).forEach(tr => {
      tr.onclick = () => {
        feld(select).value = wert(liste[Number(tr.dataset.idx)]);
        zeige();
        feld("mfaSuche").scrollIntoView({ behavior: "smooth", block: "start" });
      };
    });
  };
  uebernehme("mfaGes", gesellschaften, "mfaGesellschaft", z => z.name);
  uebernehme("mfaVerf", verfahren, "mfaVerfahren", z => z.key);

  feld("mfaCsv").onclick = () => csvExport("2fa_" + new Date(stand.zeit).toISOString().slice(0, 10) + ".csv", zeilen, [
    { key: "name", label: "Name" },
    { key: "konto", label: "Konto" },
    { key: "gesellschaft", label: "Gesellschaft" },
    { key: "mfa", label: "2FA", csv: z => janein(z.mfa) },
    { key: "standard", label: "Standard" },
    { key: "verfahren", label: "Registrierte Verfahren", csv: namen },
    { key: "admin", label: "Admin-Rolle", csv: z => janein(z.admin) },
    { key: "aktiv", label: "Anmeldung möglich", csv: z => janein(z.aktiv) },
    { key: "lizenziert", label: "Lizenz", csv: z => janein(z.lizenziert) }
  ]);
  zeige();
}
