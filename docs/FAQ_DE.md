---
title: "RC4-ADAssessment — Häufig gestellte Fragen (FAQ)"
subtitle: "DES/RC4 Kerberos-Verschlüsselungsbewertungstool"
author: "Jan Tiedemann"
date: "November 2026"
---

# RC4-ADAssessment — FAQ

## Allgemein

**F: Was macht dieses Tool?**

Es bewertet die Nutzung von DES- und RC4-Kerberos-Verschlüsselung in Ihrer
Active-Directory-Gesamtstruktur. Es prüft Domain Controller, Vertrauensstellungen,
KRBTGT, Dienstkonten (SPN/gMSA/sMSA/dMSA), KDC-Registrierungsschlüssel,
KDCSVC-Ereignisse (CVE-2026-20833) und Sicherheitsereignisprotokolle (4768/4769)
auf tatsächliche RC4/DES-Ticketnutzung. Jeder Befund enthält kopierbare
PowerShell-Korrekturmaßnahmen.

**F: Warum brauchen wir dieses Tool?**

Microsoft hat RC4 aus dem standardmäßigen Kerberos-KDC-Pfad entfernt
(CVE-2026-20833, KB5073381): Seit dem Update vom **Juli 2026** ist die Durchsetzung
der einzige unterstützte Modus. Auf aktualisierten DCs funktionieren nur noch Konten
mit *explizitem* RC4 in `msDS-SupportedEncryptionTypes` (oder ein DC mit explizit
gesetztem `DefaultDomainSupportedEncTypes`); alles andere wird bei der
Service-Ticket-Ausstellung blockiert. Dieses Tool hilft Ihnen, alle verbleibenden
RC4/DES-Abhängigkeiten zu finden, Inline-Korrekturmaßnahmen zu erhalten und den
Fortschritt der Bereinigung zu verfolgen. Prüfen Sie dies gegen die aktuelle
Microsoft-Dokumentation (KB5073381).

**F: Für wen ist dieses Tool gedacht?**

Active-Directory-Administratoren, Sicherheitsteams und Infrastruktur-Ingenieure,
die verbleibende RC4/DES-Abhängigkeiten finden und beheben müssen, nachdem die
RC4-Durchsetzung aktiv ist.

## Zeitplan & Meilensteine

**F: Was sind die wichtigsten Meilensteine für die RC4-Abschaltung?**

| Datum | Meilenstein |
|-------|-------------|
| Nov 2022 | Vertrauensstellungen und Computer verwenden standardmäßig AES, wenn das Attribut nicht gesetzt ist |
| 13. Jan 2026 | Phase „Initial Deployment" (Audit) — Registrierungsschlüssel `RC4DefaultDisablementPhase` eingeführt (Standard `1` = nur Warnung) und KDCSVC-Ereignisse 201–209 hinzugefügt (CVE-2026-20833, KB5073381) |
| 14. Apr 2026 | `DefaultDomainSupportedEncTypes` ist standardmäßig nur AES-SHA1 (`0x18`); `RC4DefaultDisablementPhase = 1` konnte noch auf Audit zurücksetzen |
| Jul 2026 (bestätigt mit dem Update vom 14. Jul 2026) | Durchsetzung ist der einzige unterstützte Modus — `RC4DefaultDisablementPhase` wird nicht mehr gelesen (entfernt) |

**F: Was gilt jetzt, da die Durchsetzung seit Juli 2026 aktiv ist, und was tun, wenn etwas ausgefallen ist?**

- Konten, die auf Standard-/Legacy-RC4-Fallback angewiesen sind, werden auf
  aktualisierten DCs bei der Service-Ticket-Ausstellung (TGS) **blockiert**.
- Konten ohne gesetztes `msDS-SupportedEncryptionTypes` verwenden AES (sicher).
- Konten mit AES in `msDS-SupportedEncryptionTypes` verwenden AES (sicher).
- Konten mit explizitem RC4 (`0x1C`) funktionieren weiterhin als Ausnahmen.
- Wenn etwas ausgefallen ist: Betroffene Konten über Sicherheitsereignis 4769,
  KDCSVC-Ereignisse 203/204/208/209 und die Bewertung identifizieren und dann
  beheben (zuerst AES, explizite Einzelkonto-Ausnahme nur als letzter Ausweg).

## Voraussetzungen

**F: Welche Berechtigungen werden benötigt?**

Domänen-Administrator oder gleichwertig. Für die Ereignisprotokollanalyse wird die
Mitgliedschaft in der Gruppe „Ereignisprotokollleser" benötigt. Netzwerkzugriff
über WinRM (Port 5985) oder RPC (Port 135) zu den Domain Controllern ist
erforderlich.

**F: Welche PowerShell-Version wird benötigt?**

PowerShell 5.1 oder höher. PowerShell 7+ wird für die parallele
Gesamtstruktur-Überprüfung mit `Invoke-RC4ForestAssessment -Parallel` benötigt.

**F: Welche Module sind Voraussetzung?**

Die Module `ActiveDirectory` und `GroupPolicy` (RSAT-Tools). Installation:

```
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

## Scan & Nutzung

**F: Wie lange dauert ein Scan?**

- Schnellscan (nur Konfiguration): ca. 30 Sekunden
- Tiefenscan (alle Benutzer/Computer): ca. 1–2 Minuten
- Vollständiger Scan mit Ereignisprotokollen: ca. 3–5 Minuten

**F: Was ist der Unterschied zwischen Schnellscan und Tiefenscan?**

Der Schnellscan prüft Domain Controller, Vertrauensstellungen, KRBTGT und
Dienstkonten mit SPNs. Der Tiefenscan (`-DeepScan`) überprüft zusätzlich alle
aktivierten Benutzerkonten und alle Computerkonten (außer DCs) auf RC4/DES-
Konfigurationen. Der Tiefenscan enthält KEINE Ereignisprotokollanalyse —
kombinieren Sie ihn mit `-AnalyzeEventLogs` für vollständige Abdeckung.

**F: Kann das Tool eine gesamte Multi-Domain-Gesamtstruktur scannen?**

Ja. `Invoke-RC4ForestAssessment` scannt alle Domänen der Gesamtstruktur.
Optionale Parallelverarbeitung mit `-Parallel -MaxParallelDomains 5` ist unter
PowerShell 7+ verfügbar.

**F: Was sind die drei Hauptbefehle?**

| Befehl | Zweck |
|--------|-------|
| `Invoke-RC4Assessment` | Hauptbewertung für eine einzelne Domäne |
| `Invoke-RC4ForestAssessment` | Gesamtstruktur-Bewertung über alle Domänen |
| `Invoke-RC4AssessmentComparison` | Vergleich zweier JSON-Exporte zur Fortschrittsverfolgung |

**F: Können wir den Fortschritt der Bereinigung verfolgen?**

Ja. Exportieren Sie Ergebnisse als JSON mit `-ExportResults` und vergleichen Sie
dann zwei Durchläufe:

```
Invoke-RC4AssessmentComparison -BaselineFile vorher.json -CurrentFile nachher.json -ShowDetails
```

Der Vergleich umfasst DC-Verschlüsselung, Vertrauensstellungen, Konten,
KDC-Registrierung, KDCSVC-Ereignisse und Ereignisprotokoll-Ticketzähler.

**F: Welche Exportformate sind verfügbar?**

JSON (vollständige Daten) und CSV (Zusammenfassungstabelle), gespeichert im
Ordner `.\Exports\`. Mit `-IncludeGuidance` wird zusätzlich eine
`.txt`-Leitfadendatei generiert.

## Technische Details

**F: Deckt das Tool CVE-2026-20833 ab?**

Ja, vollständig. Das Tool scannt KDCSVC-Systemprotokoll-Ereignisse 201–209, prüft
die `RC4DefaultDisablementPhase`-Registrierungswerte auf allen DCs und bildet alle
Anforderungen des KB-Artikels ab, einschließlich Überwachungsmodus (Wert 1) und
Durchsetzungsmodus (Wert 2) auf DCs ohne das Juli-2026+-Update (auf aktualisierten DCs wird der Wert nicht mehr gelesen).

**F: Ich sehe keine KDCSVC-Events 201–209 auf meinen DCs. Bedeutet das, dass RC4 nicht mehr verwendet wird?**

**Nein.** Das ist ein häufiger Irrtum. Die KDCSVC-Events 201–209 sind ein
**CVE-spezifischer Warnmechanismus**, kein allgemeiner RC4-Scanner. Microsoft
stellt in KB5073381 klar: *„Audit-Ereignisse im Zusammenhang mit dieser Änderung
werden nur erzeugt, wenn Active Directory keine AES-SHA1-Diensttickets oder
Sitzungsschlüssel ausstellen kann. Das Fehlen von Audit-Ereignissen garantiert
nicht, dass alle Nicht-Windows-Geräte die Kerberos-Authentifizierung nach dem
April-Update erfolgreich akzeptieren."*

Viele legitime RC4-Szenarien erzeugen **keine KDCSVC-Events**, darunter:

- Konten ohne gesetztes `msDS-SupportedEncryptionTypes`, die implizit auf RC4
  zurückfallen
- RC4-Sitzungsschlüssel, die in Security-Events 4768/4769 sichtbar sind, aber
  keine KDC-Fallback-Logik auslösen
- Legacy-Dienstkonten mit formal gültiger, aber kryptografisch schwacher
  Konfiguration

Genau deshalb korreliert RC4-ADAssessment mehrere Datenquellen (AD-Attribute,
KDC-Registrierung, KDCSVC-Events *und* Security-Ereignisprotokolle 4768/4769),
anstatt sich auf ein einzelnes Signal zu verlassen. Keine KDCSVC-Events bedeutet
nicht, dass kein RC4 vorhanden ist.

Referenzen:

- [KB5073381 — CVE-2026-20833-Bereitstellungsleitfaden](https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc)
- [RC4-Nutzung in Kerberos erkennen und beheben](https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

**F: Was ist der Unterschied zwischen Kerberos-Tickets und Sitzungsschlüsseln (Session Keys)?**

Kerberos verwendet zwei getrennte kryptografische Ebenen, die jeweils unabhängig
voneinander RC4 oder AES nutzen können:

- **Tickets (TGT und TGS):** Das TGT (Ticket Granting Ticket) wird bei der
  Erstanmeldung (AS-REQ) ausgestellt und mit dem Schlüssel des KRBTGT-Kontos
  verschlüsselt. Das TGS (Dienstticket) wird beim Zugriff auf einen Dienst
  (TGS-REQ) ausgestellt und mit dem Schlüssel des Ziel-Dienstkontos
  verschlüsselt. Der Verschlüsselungstyp des Tickets wird durch das Attribut
  `msDS-SupportedEncryptionTypes` des Zielkontos und die KDC-Konfiguration
  bestimmt. Diesen Wert zeigt das Feld `TicketEncryptionType` in den
  Security-Ereignissen 4768/4769.
- **Sitzungsschlüssel (Session Keys):** Ein temporärer symmetrischer Schlüssel,
  der vom KDC erzeugt und im Ticket hinterlegt wird. Der Sitzungsschlüssel
  verschlüsselt die laufende Kommunikation zwischen Client und Dienst (bzw.
  Client und KDC). Sein Verschlüsselungstyp wird separat ausgehandelt und kann
  sich vom Ticket-Verschlüsselungstyp unterscheiden.

**Warum das für die RC4-Bewertung wichtig ist:** Ein Dienstticket kann
AES-verschlüsselt sein, während der darin enthaltene Sitzungsschlüssel RC4
verwendet — oder umgekehrt. KDCSVC-Events 201–209 werden nur ausgelöst, wenn
der KDC für ein Konto **kein AES ausstellen kann** — weder für Tickets noch für
Sitzungsschlüssel (KB5073381: *„werden nur erzeugt, wenn Active Directory keine
AES-SHA1-Diensttickets oder Sitzungsschlüssel ausstellen kann"*). Wenn AES
jedoch **konfiguriert ist**, RC4 aber trotzdem **tatsächlich ausgehandelt wird**
— z. B. weil der Client RC4 anfordert oder weil das Konto migriert wurde
(ADMT) ohne anschließende Kennwortänderung — wird **kein KDCSVC-Event
erzeugt**. Diese stillen RC4-Nutzungen sind nur in den Feldern
`TicketEncryptionType` und `SessionEncryptionType` der Security-Ereignisse
4768/4769 sichtbar — genau deshalb enthält RC4-ADAssessment die
Ereignisprotokoll-Korrelation als kritische Erkennungsebene. Microsofts eigenes
Skript `Get-KerbEncryptionUsage.ps1`
([Kerberos-Crypto](https://github.com/microsoft/Kerberos-Crypto)) trackt
`Ticket`- und `SessionKey`-Verschlüsselungstypen aus demselben Grund getrennt.

Referenzen:

- [MS-KILE — Kerberos Protocol Extensions](https://learn.microsoft.com/openspecs/windows_protocols/ms-kile/2a32282e-6ab7-4f56-b532-870c74e1c653)
- [KB5073381 — CVE-2026-20833-Bereitstellungsleitfaden](https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc)
- [RC4-Nutzung in Kerberos erkennen und beheben](https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

**F: Im Event 4769 zeigt der Abschnitt „Account" den Wert `0x0`, aber der
Abschnitt „Service" zeigt `0x1C` — warum?**

Das sorgt häufig für Verwirrung. Event 4769 (TGS-Dienstticketanforderung) enthält
drei Abschnitte, die verschiedene Perspektiven derselben Ticketanforderung zeigen:

| Abschnitt | Was er anzeigt | Beispiel |
|-----------|---------------|----------|
| **Account Information** | Das rohe AD-Attribut `msDS-SupportedEncryptionTypes` des *anfragenden* Kontos | `0x0` (nicht gesetzt) |
| **Service Information** | Die *effektiv berechneten* Verschlüsselungstypen für den *Zieldienst* | `0x1C` (RC4 + AES128 + AES256) |
| **Domain Controller Information** | Der KDC, der die Anforderung verarbeitet hat | `0x0` (ebenfalls nicht auf dem DC-Objekt gesetzt) |

Der Abschnitt „Account" liest den Attributwert **direkt aus dem AD** — wenn
`msDS-SupportedEncryptionTypes` nicht konfiguriert ist, zeigt er `0x0`. Der
Abschnitt „Service" zeigt die **effektiven** Verschlüsselungstypen, die der KDC
berechnet hat, indem er prüft, welche kryptografischen Schlüssel tatsächlich in
der AD-Datenbank für dieses Konto vorhanden sind. Da DCs ab DFL 2008 automatisch
AES128- und AES256-Schlüssel generieren (zusätzlich zum RC4/NT-Hash), weiß der
KDC, dass alle drei Schlüsseltypen verfügbar sind — daher `0x1C`.

**Warum das für die RC4-Härtung wichtig ist:**

Bei `msDS-SupportedEncryptionTypes = 0x0` greift der KDC auf
`DefaultDomainSupportedEncTypes` (den domänenweiten Standard) zurück. Vor den
Durchsetzungs-Updates 2026 **enthielt** dieser Standard RC4, sodass RC4-Tickets
ausgestellt werden konnten, wenn ein Client sie anforderte. Da die Durchsetzung
jetzt aktiv ist, ist der Standard `0x18` (nur AES), sodass Konten mit `0x0` keine
RC4-Tickets mehr erhalten — keine manuelle Konfiguration notwendig.

Wenn Sie `msDS-SupportedEncryptionTypes = 0x1C` jedoch **explizit** auf einem
Konto setzen, überschreiben Sie den neuen Standard und **halten RC4 aktiv** —
auch bei aktiver Durchsetzung. Das ist als Übergangslösung oder Ausnahme nützlich, sollte
aber nicht dauerhaft bestehen bleiben.

**Beispiel — Event 4769 auf einem DC, der ein Ticket für sich selbst anfordert:**

```
Account Information:
    Account Name:                    F1DC1$@FOREST1.NET
    MSDS-SupportedEncryptionTypes:   0x0 (N/A)        ← nicht im AD gesetzt
    Available Keys:                  N/A

Service Information:
    Service Name:                    F1DC1$
    MSDS-SupportedEncryptionTypes:   0x1C (RC4, AES128-SHA96, AES256-SHA96)
    Available Keys:                  RC4, AES128-SHA96, AES256-SHA96

Additional Information:
    Ticket Encryption Type:          0x12             ← AES256 ✓
    Session Encryption Type:         0x12             ← AES256 ✓
    Failure Code:                    0x0              ← Erfolgreich
```

Obwohl das Kontoattribut `0x0` ist und der Client neben AES auch RC4-Varianten
angeboten hat, hat der KDC **AES256 für Ticket und Sitzungsschlüssel** gewählt —
er bevorzugt den stärksten verfügbaren Algorithmus. Dieser DC ist sauber. Mit dem
durchgesetzten Standard `0x18` (nur AES) für Konten mit `0x0` bleibt dieses
Verhalten gleich — AES256 würde weiterhin gewählt, RC4 wäre dann nicht
einmal mehr eine Option.

**F: Was ist mit dem AzureADKerberos-Objekt in der DC-OU?**

Es wird automatisch erkannt und von den DC-Zählern ausgeschlossen. Das
AzureADKerberos-Objekt ist ein schreibgeschützter Proxy für Entra ID Cloud
Kerberos Trust — es ist kein echter Domain Controller. Ändern Sie seine
Verschlüsselungseinstellungen nicht manuell.

**F: Muss der KDC RC4 aktiviert haben, um RC4-Tickets für Ausnahmekonten auszustellen?**

**Nein.** Der RC4-Codepfad bleibt im KDC auch unter der Juli-2026-Durchsetzung bestehen. Das Setzen
von `msDS-SupportedEncryptionTypes = 0x1C` auf einem Dienstkonto reicht aus — der
KDC stellt RC4-Tickets nur für dieses spezifische Konto aus, während alle anderen
Konten AES-only bleiben. Der `DefaultDomainSupportedEncTypes`-Registrierungsschlüssel
(KDC-Fallback) muss dafür **nicht** RC4 enthalten. Hinweis: Dies ist unabhängig von
der GPO „Netzwerksicherheit: Für Kerberos zulässige Verschlüsselungstypen konfigurieren",
die `msDS-SupportedEncryptionTypes` auf Computerobjekte in AD schreibt.

**F: Welcher Verschlüsselungstyp-Wert wird empfohlen?**

- **`0x18` (24)** = AES128 + AES256 — **Empfohlen (nur AES)**
- **`0x1C` (28)** = RC4 + AES128 + AES256 — Letzter Ausweg für Legacy-Anwendungen
- **`0x3C` (60)** = RC4 + AES128 + AES256 + AES256-SK — Historisch empfohlen
  (durch `0x18` ersetzen)
- **`0x80000018` (2147483672)** = AES128 + AES256 + Future — CIS-Benchmark-GPO-Wert

**F: Was bedeuten die Verschlüsselungstyp-Codes in den Ereignisprotokollen (4768/4769)?**

Das sind die Werte aus `TicketEncryptionType` und `SessionKeyEncryptionType` der
Security-Events — sie zeigen den einzelnen Algorithmus, der für ein bestimmtes
Ticket oder einen Sitzungsschlüssel verwendet wurde (anders als die
Bitmask-Werte oben, die Kontokonfigurationen sind):

| Hex | Algorithmus | Status |
|-----|-------------|--------|
| `0x1` | DES-CBC-CRC | Unsicher — deaktiviert seit Win 7 / Server 2008 R2 |
| `0x3` | DES-CBC-MD5 | Unsicher — deaktiviert seit Win 7 / Server 2008 R2 |
| `0x11` | AES128-CTS-HMAC-SHA1-96 | Sicher |
| `0x12` | AES256-CTS-HMAC-SHA1-96 | **Empfohlen** — stärkster Standardtyp |
| `0x17` | RC4-HMAC | Schwach — seit Juli 2026 für Diensttickets ohne Ausnahme blockiert |
| `0x18` | RC4-HMAC-EXP | Unsicher — Export-RC4 |

`SessionKeyEncryptionType` ist nur auf DCs mit dem kumulativen Update ab
Januar 2025 verfügbar (erweitertes Event-Format). Ältere DCs liefern nur
`TicketEncryptionType`.

**F: Welche Werte hat `RC4DefaultDisablementPhase`?**

Auf DCs **mit** dem Juli-2026+-Update ist die Durchsetzung der einzige
unterstützte Modus, und dieser Wert wird nicht mehr gelesen. Die folgenden Werte
gelten nur für DCs **ohne** dieses Update (prüfen Sie dies gegen die aktuelle
Microsoft-Dokumentation, KB5073381). Der Registrierungsschlüssel befindet sich unter:

```
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters
```

| Wert | Modus | Wirkung |
|:----:|-------|---------|
| 0 | Rollback (still) | RC4 erlaubt, keine KDCSVC-Events |
| 1 | Rollback (Audit) | RC4 erlaubt, KDCSVC-Events 201/202 und 206/207 werden pro RC4-Anfrage geloggt |
| 2 | Durchsetzung | `DefaultDomainSupportedEncTypes` wird intern auf `0x18` gesetzt, RC4 blockiert |
| Nicht gesetzt | Durchsetzung (implizit) | Nach April 2026 CU identisch mit `2`; mit dem Juli-2026+-Update wird der Wert ignoriert |

KDC-Neustart erforderlich nach Änderung (`Restart-Service Kdc`).

**F: Was hat sich mit dem April-2026-Patch geändert?**

Der April-Patch hat `DefaultDomainSupportedEncTypes` intern auf `0x18`
(nur AES) gesetzt. Konten ohne gesetztes `msDS-SupportedEncryptionTypes` erhalten keine
RC4-Tickets mehr. Konten mit explizitem `0x1C` (RC4+AES) funktionieren weiterhin.
Ein Rollback auf `RC4DefaultDisablementPhase = 1` (Audit) war bis zum Juli-2026-Update
noch möglich; auf aktualisierten DCs gibt es diese Option nicht mehr.

**F: Wie wurden Produktion vs. Test/QA behandelt (DCs ohne das Juli-2026+-Update)?**

- **Produktion (historisch):** `RC4DefaultDisablementPhase = 1` auf allen
  DCs setzen — nur Audit, RC4 funktioniert weiter, KDCSVC-Events werden geloggt
- **Test/QA (frühzeitig durchsetzen):** `RC4DefaultDisablementPhase = 2` auf allen
  DCs setzen — RC4 blockiert für Konten ohne explizite `0x1C`-Ausnahme

Mit dem Juli-2026+-Update ist die Durchsetzung überall aktiv; beheben Sie
verbleibende Abhängigkeiten pro Konto.

**F: Sollte ich `DefaultDomainSupportedEncTypes` domänenweit auf `0x1C` setzen?**

**Nein — niemals.** Das aktiviert RC4 für *alle* Konten ohne explizite
Verschlüsselungstypen und macht die gesamte Domäne anfällig für CVE-2026-20833.
Verwenden Sie stattdessen pro Konto `msDS-SupportedEncryptionTypes = 0x1C` nur
für einzelne Legacy-Dienste, die RC4 tatsächlich benötigen.

> **Hinweis:** Auf Domain Controllern mit einem **explizit gesetzten**
> `DefaultDomainSupportedEncTypes`-Registrierungswert wird das Verhalten durch die
> April-2026-Änderungen **nicht** beeinflusst. Der Patch ändert nur den *impliziten*
> Standard für DCs, bei denen der Schlüssel nicht gesetzt ist. Wenn Sie
> `DefaultDomainSupportedEncTypes` bereits konfiguriert haben, hat Ihr Wert Vorrang
> — aber ein Audit-Event KDCSVC Event ID 205 wird trotzdem geloggt, wenn der
> konfigurierte Wert RC4 enthält.
> ([Quelle: KB5073381](https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc))

**F: Was macht die GPO „Kerberos-Verschlüsselungstypen konfigurieren"?**

Sie konfiguriert, welche Verschlüsselungstypen ein Computer anbietet und
akzeptiert. Aktivieren Sie AES128 + AES256 + Zukünftige Verschlüsselungstypen
(= `0x80000018`, CIS-Benchmark). Diese GPO schreibt
`msDS-SupportedEncryptionTypes` auf Computerobjekte im AD. Sie ist getrennt von
`DefaultDomainSupportedEncTypes` (KDC-Registry-Fallback für Konten ohne Attribut).

**F: Wie funktioniert die Erkennung „Fehlende AES-Schlüssel"?**

Konten werden markiert, wenn `msDS-SupportedEncryptionTypes` nicht gesetzt ist
**und** `PasswordLastSet` vor dem AES-Schwellendatum der Domäne liegt (dem Datum
der DFL-Erhöhung auf 2008, ermittelt über das Erstellungsdatum der Gruppe
„Read-only Domain Controllers"). Diese Konten haben möglicherweise keine
AES-Schlüssel **in der Datenbank**, da ihr Kennwort vor der DFL-Erhöhung gesetzt
wurde. Dies betrifft auch migrierte Konten (z. B. ADMT), bei denen nur der
NT-Hash injiziert wurde.

**Wichtig:** `msDS-SupportedEncryptionTypes` steuert nur die Kerberos-**Ticket-
Aushandlung** — es bestimmt NICHT, welche Schlüssel in der Datenbank gespeichert
werden. Auf jedem DC mit DFL >= 2008 werden AES-Schlüssel bei jeder
Kennwortänderung immer generiert, unabhängig von diesem Attribut. Dies wurde über
[DSInternals](https://github.com/MichaelGrafnetter/DSInternals)
`Get-ADReplAccount` und das Event-4768-v2-Feld `AccountAvailableKeys` bestätigt.
Lösung: Kennwort zurücksetzen.

**F: Was erkennt die AES/RC4-Korrelation?**

Konten, die AES in AD *konfiguriert* haben, aber immer noch RC4-Tickets erhalten
(sichtbar in den Ereignisprotokollen). Mögliche Ursachen:

1. **Migrierte Konten** (z. B. ADMT) — nur der NT-Hash wurde injiziert, es
   existieren keine AES-Schlüssel in der Datenbank trotz Attribut oder
   Domänen-Standardwerten
2. **Alte Kennwörter** — Kennwort wurde vor der DFL-2008-Erhöhung gesetzt
3. **Client-seitige RC4-Präferenz** — der Client (nicht das Konto) fordert RC4 an

Überprüfen Sie mit [DSInternals](https://github.com/MichaelGrafnetter/DSInternals)
`Get-ADReplAccount` oder dem Event-4768-v2-Feld `AccountAvailableKeys`, ob
tatsächlich AES-Schlüssel in der Datenbank existieren. Lösung: Kennwort
zurücksetzen.

**F: Bietet das Tool Korrekturmaßnahmen?**

Ja. Jeder Befund enthält direkt kopierbare PowerShell-Korrekturmaßnahmen. Der
Schalter `-IncludeGuidance` fügt ein vollständiges Referenzhandbuch hinzu, das
Audit-Einrichtung, SIEM-Abfragen, KRBTGT-Rotation und den RC4-Durchsetzungszeitplan
abdeckt.

**F: Muss ich Verschlüsselungstypen auf allen Computerkonten setzen?**

**Nein.** Seit November 2022 tritt der RC4-Fallback für Computer nur auf, wenn das
Attribut des Clients einen Wert ungleich Null hat UND der DC kein AES hat. Wenn
Ihre DCs AES per GPO konfiguriert haben, ist keine Aktion auf normalen
Computerkonten erforderlich.

## Auswirkungen & Nebeneffekte

**F: Was ist mit Linux-Diensten, die Kerberos-Keytabs verwenden?**

Kennwortzurücksetzungen machen bestehende Keytab-Dateien ungültig. Linux-Dienste
(Apache, Nginx, SSSD, Samba, PostgreSQL usw.) müssen ihre Keytabs über `ktpass`
(Windows) oder `ktutil` (Linux) neu generieren. Die `-IncludeGuidance`-Ausgabe
enthält Schritt-für-Schritt-Anleitungen zur Keytab-Neugenerierung.

**F: Was ist der empfohlene Ablauf?**

1. **Entdeckung** — Vollständiger Scan mit Ereignisprotokollen und Export
2. **Bereinigung** — Behebung der kritischsten Probleme mit Inline-Korrekturmaßnahmen
3. **Validierung** — Vergleich von Baseline- und aktueller Bewertung
4. **Tiefenprüfung** — Scan aller Benutzer- und Computerkonten
5. **Abschlussbereiniung** — Kennwortzurücksetzungen für verbleibende Konten
6. **Abschlussvalidierung** — Bestätigung, dass alles bereinigt ist — keine verbleibenden RC4/DES-Abhängigkeiten

Die Durchsetzung ist bereits aktiv; dieser Ablauf dient dazu, verbleibende
Abhängigkeiten zu finden und zu beheben. Wenn etwas ausgefallen ist, identifizieren
Sie die betroffenen Konten zuerst über Sicherheitsereignis 4769, KDCSVC-Ereignisse
203/204/208/209 und die Bewertung.

**F: Was sind die „Drei Kriterien für Auswirkungen" — woran erkenne ich, ob die Durchsetzung etwas stört?**

Eine Dienstticketanforderung schlägt NUR dann fehl, wenn **alle drei**
Kriterien gleichzeitig erfüllt sind:

1. **Durchsetzungsmodus ist aktiv** — der DC hat das April-2026-Update (oder
   später); mit dem Juli-2026+-Update ist die Durchsetzung der einzige
   unterstützte Modus (auf DCs ohne dieses Update darf der DC nicht manuell auf
   Audit-Modus gesetzt sein, `RC4DefaultDisablementPhase = 1`).
2. **Das Ziel-Dienstkonto hat kein explizites `msDS-SupportedEncryptionTypes`** —
   das Attribut ist `0` oder nicht definiert, sodass es den Domänenstandard
   verwendet.
3. **Der `DefaultDomainSupportedEncTypes`-Registrierungsschlüssel ist auf dem KDC
   nicht definiert** — keine Admin-Überschreibung auf diesem Domain Controller.

Wenn **eines** dieser Kriterien nicht erfüllt ist, ist die Anforderung **nicht
betroffen**. Um den Dienst im Notfall wiederherzustellen, brechen Sie eines der
drei Kriterien — z. B. `msDS-SupportedEncryptionTypes = 0x1C` auf dem betroffenen
Konto setzen oder `DefaultDomainSupportedEncTypes` auf dem DC definieren
(unsicher). Die Rückkehr zum Audit-Modus per `RC4DefaultDisablementPhase = 1`
funktioniert nur auf DCs ohne das Juli-2026+-Update.

**F: Was ändert sich mit Windows Server 2025 Domain Controllern (Kerb3961)?**

Windows Server 2025 hat die **Kerb3961-Bibliothek** (benannt nach RFC 3961)
eingeführt, die die Auswahl der Kerberos-Verschlüsselungstypen grundlegend
ändert:

- **Keine RC4-TGTs**: Server-2025-DCs stellen in keinem Modus RC4-verschlüsselte
  Ticket Granting Tickets (TGTs) aus — das ist seit RTM beabsichtigt und
  unabhängig von den Durchsetzungsphasen. Ein Client, der nur RC4 unterstützt,
  erhält kein TGT von einem solchen DC.
- **Kein impliziter RC4-Fallback**: Wenn ein Konto keine AES-Schlüssel hat, wird
  Server 2025 nicht stillschweigend ein RC4-Ticket ausstellen (anders als
  Server 2022 und früher). Die Authentifizierung schlägt mit
  `KDC_ERR_ETYPE_NOSUPP` fehl.
- **Legacy-Registrierung ignoriert**: Der `SupportedEncryptionTypes`-
  Registrierungsschlüssel unter
  `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters` wird von
  Server 2025 ignoriert. Die Konfiguration erfolgt jetzt über Gruppenrichtlinien.
- **DES vollständig entfernt**: DES ist aus dem gesamten Kerberos-Stack entfernt.

**Vor der Heraufstufung eines Server-2025-DCs** stellen Sie sicher, dass alle
Dienstkonten `msDS-SupportedEncryptionTypes` auf AES aktualisiert haben
(`0x18` oder `0x1C`), um Authentifizierungsausfälle zu vermeiden. Dies ist
unabhängig von den Durchsetzungsphasen April/Juli 2026.

Die Kerb3961-Bibliothek legt langjährige Fehlkonfigurationen offen, die zuvor
durch älteres KDC-Verhalten (stille RC4-Fallbacks) verborgen waren. Wenn RC4-
Nutzung in Ihrer Umgebung trotz Versuchen, sie zu beseitigen, „wieder auftauchte",
beseitigt Kerb3961 diese fest codierten Fallback-Pfade.

**F: Werden KDCSVC-Events 201–209 für TGT-Anforderungen erzeugt?**

**Nein.** KDCSVC-Events 201–209 werden **nur für Dienstticket-Anforderungen
(TGS)** erzeugt, nicht für Ticket Granting Ticket (TGT)-Anforderungen. Das
bedeutet:

- Wenn ein Fehler auf der **TGT-Ebene** auftritt (z. B. ein Windows Server 2025
  DC, der ein RC4-TGT für einen Legacy-Client verweigert), werden Sie **kein**
  Event 201–209 im Systemprotokoll sehen.
- Wenn ein Ziel-Dienstkonto ein **explizit definiertes**
  `msDS-SupportedEncryptionTypes` hat, erzeugt der KDC keine Audit-Events für
  dieses Konto, da die explizite Konfiguration bedeutet, dass es von den
  Standardänderungen nicht betroffen ist.

Um TGT-Ebenen-Fehler zu erkennen, prüfen Sie Security-Event **4768**
(TGT-Anforderung) auf Fehlercodes und das Feld `TicketEncryptionType`. Event 4769
deckt Dienstticket-Anforderungen (TGS) ab; 4768 und 4769 sind eigenständige
Audit-Events, getrennt von KDCSVC.

**F: Wie sieht die Wiederherstellung aus, jetzt da die Juli-2026-Durchsetzung aktiv ist?**

Mit dem Juli-2026-Update ist die Durchsetzung der einzige unterstützte Modus — der
Registrierungsschlüssel `RC4DefaultDisablementPhase` wird nicht mehr gelesen, ein
Rollback auf Audit-Modus ist nicht mehr möglich. Microsoft berücksichtigt explizit
gesetzte Admin-Konfiguration, daher bleiben zwei Notfall-Optionen bestehen (prüfen
Sie dies gegen die aktuelle Microsoft-Dokumentation, KB5073381):

1. **Pro Konto**: `msDS-SupportedEncryptionTypes` explizit auf dem betroffenen
   Konto setzen (z. B. `0x1C` für RC4+AES-Ausnahme).
2. **Pro DC**: `DefaultDomainSupportedEncTypes` auf dem DC setzen, um RC4
   einzuschließen (z. B. `0x1C`) — **UNSICHER**, nur als Notfallmaßnahme
   verwenden.

Der RC4-Codepfad bleibt im KDC auch unter der Durchsetzung bestehen.
`msDS-SupportedEncryptionTypes = 0x1C` auf einem bestimmten Konto reicht aus —
der KDC stellt RC4-Tickets nur für dieses Konto aus, während alle anderen
AES-only bleiben.

## Installation

**F: Wie installiere ich das Tool?**

```
Install-Module -Name RC4-ADAssessment
Import-Module RC4-ADAssessment
```

**F: Nimmt das Tool Änderungen im Active Directory vor?**

Nein. Das Tool arbeitet ausschließlich **lesend**. Es fragt AD-Attribute,
Registrierungsschlüssel und Ereignisprotokolle ab, ändert aber nichts. Die
Korrekturmaßnahmen werden angezeigt, damit der Administrator sie prüfen und
manuell ausführen kann.
