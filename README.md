# FiveM PC Check

Verificare locala, **doar citire**, pentru PC check-uri pe servere FiveM. Nu ia fisiere personale si se
sterge singur dupa rulare. Raportul HTML (cu numele userului si al PC-ului mascate) este trimis automat
staff-ului serverului, doar pentru cheia de sesiune data de staff; o copie ramane pe Desktop.
Jucatorul vede asta pe ecranul de consimtamant, inainte sa accepte. `-NoUpload` opreste trimiterea.

## Cum se ruleaza

### Cheia de sesiune (obligatorie)

PC check-ul porneste **doar cu o cheie data de staff**, semnata cu cheia privata a staff-ului si valabila
cateva minute. Fara cheie valida (lipsa, expirata, falsa sau modificata) scriptul se opreste. ID-ul cheii
devine ID-ul verificarii si apare in raport, sub sigiliu.

**Pe PC-ul staff-ului**, in folderul `Documents\PCCheck-Staff` (contine `staff-private.key`):

```powershell
.\New-SessionKey.ps1
```

Comanda completa pentru jucator e copiata in clipboard. O trimiti jucatorului; el apasa **Win+R**, lipeste si
apasa **Ctrl+Shift+Enter** (Administrator). `-Minutes 30` pentru o cheie valabila mai mult (maxim 60).

- `staff-private.key` e **secreta**: o dai doar staff-ului de incredere, pe canal privat. Nu o urca niciodata pe GitHub.
- Daca cheia privata scapa: `.\New-SessionKey.ps1 -Init` intr-un folder nou, pui noua cheie publica in
  `PCCheck.ps1` (`$StaffPublicKey`) si urci scriptul. Cheile vechi nu mai merg.
- Pe stream verifici: **ID** = cheia generata de tine, **SCRIPT** = amprenta oficiala.

**Varianta cu fisiere:** jucatorul primeste `Start-PCCheck.cmd` + `PCCheck.ps1`, da dublu-click si lipeste cheia
(doar partea de dupa `-Key`).

Parametri (pentru teste): `-LookbackDays 7`, `-ReportDir`, `-SkipUsn`, `-NoSelfDelete`, `-NoOpen`,
`-HashList <fisier sau URL>` (implicit lista oficiala `hashes.txt` de pe GitHub).
### Lista de hash-uri (cheat-uri redenumite)

Un cheat redenumit (`svchost_helper.exe`) nu se prinde dupa nume. Cu `-HashList`, scriptul compara
**SHA1/SHA256** ale executabilelor rulate din locatiile userului si **toate SHA1-urile din Amcache**
(inclusiv fisiere sterse de mult) cu lista voastra. Format: o linie per hash, optional un nume:

```text
# comentariu
65fbcef4c1fac43139ff49e279c9bd22cba9c633fe21dbe90a533c07ef8d6d6f  Eulen loader v3
da39a3ee5e6b4b0d3255bfef95601890afd80709                          RedEngine injector
```

Hash-urile le colectati voi, din fisierele confiscate la check-uri (`Get-FileHash fisier.exe`), si le tineti
pe hostul vostru. Lista doar se **descarca**, nimic nu se trimite de pe PC-ul jucatorului.
Scriptul nu vine cu hash-uri incluse: nu public hash-uri pe care nu le-am verificat.

```powershell
Lista oficiala `hashes.txt` din repo se incarca automat; `-HashList` doar daca folositi alta lista.
```

### Amprenta scriptului

La final consola afiseaza `SCRIPT: <SHA256>` (hash-ul textului, la fel din fisier sau prin `irm`). Staff-ul calculeaza
valoarea de referinta o singura data, pe fisierul oficial:

```powershell
-join ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes(([IO.File]::ReadAllText("$PWD\PCCheck.ps1")).Replace("`r`n","`n"))) | % { $_.ToString("X2") })
```

Daca valoarea din consola difera, jucatorul a rulat o copie modificata.

## Ce detecteaza

| Zona | Ce cauta |
|---|---|
| Procese | nume/metadate de cheat-uri, injectoare, debuggere, macro (AHK), cleanere; **programe redenumite** (metadatele fisierului spun altceva decat numele); procese care imita procese Windows |
| Overlay stream-proof | ferestre cu `WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`: se vad pe monitor, dar **nu apar in OBS, Discord, screenshot** |
| Overlay extern | ferestre topmost + layered + click-through peste FiveM, de la programe nesemnate sau host-uri de script (powershell, python, rundll32) |
| Hijack prin aplicatii legit | DLL-uri nesemnate injectate in NVIDIA Overlay/App, Medal, OBS, Discord, Steam, Overwolf, Game Bar, RTSS; overlay-uri legit care acopera jocul (de verificat manual) |
| Injectie in FiveM | DLL-uri nesemnate din afara FiveM.app/GTA in procesul jocului; `plugins`, `mods`, DLL-uri proxy (`dinput8`, `dxgi`, `version`...) |
| Rulat si sters (unload + delete) | **BAM** (executie + fisier lipsa), **Prefetch** (executii, fisiere incarcate, exe sters), **jurnal NTFS USN** (exe/dll/sys/.pf sterse), **Recycle Bin**, detectii Windows Defender |
| Anti-forensic | **servicii de urmarire repornite dupa boot** (PcaSvc, DPS, Dnscache, SysMain, Event Log: repornirea goleste memoria pe care o citeste check-ul), loguri Windows golite (104/1102), jurnal USN recreat/sters, Prefetch golit/dezactivat, SysMain/BAM oprite, excluderi Defender, comenzi de stergere in istoricul PowerShell, restart chiar inainte de check, Windows reinstalat |
| Cheat-uri externe | procese care tin un **handle deschis catre FiveM** cu drepturi de citire/scriere a memoriei (asa citeste un ESP/aimbot extern jocul); proces care ruleaza dintr-un exe deja sters |
| Unload (eject) | lista de **DLL-uri descarcate** pastrata de ntdll in FiveM si in aplicatiile de overlay: un cheat injectat si scos ramane acolo chiar daca fisierul a fost sters |
| Istoric lung | **Amcache** (toate executabilele inventariate de Windows, cu **SHA1**, nume original, editor; pe Win11 24H2+ din `InventoryApplicationFile.db`), **SRUM** (~30 zile: ce programe au rulat si **cat trafic de retea** au facut), **Jump Lists / Recent** (doar cai de executabile si arhive cu nume de cheat). Fisierele blocate se copiaza prin shadow copy intr-un folder temporar care se sterge imediat |
| Cheat-uri redenumite | metadate (nume original / produs / editor) din fisier si din Amcache; **hash-uri** comparate cu lista voastra; executabile **nesemnate si impachetate** cu VMProtect / Themida / Enigma / UPX (asa vin aproape toate loaderele) |
| Istoric lung | **Amcache** (toate executabilele inventariate de Windows, cu **SHA1**, nume original, editor; pe Win11 24H2+ din `InventoryApplicationFile.db`), **SRUM** (~30 zile: ce programe au rulat si **cat trafic de retea** au facut), **Jump Lists / Recent** (doar cai de executabile si arhive cu nume de cheat). Fisierele blocate se copiaza prin shadow copy intr-un folder temporar care se sterge imediat |
| Cheat-uri redenumite | metadate (nume original / produs / editor) din fisier si din Amcache; **hash-uri** comparate cu lista voastra; executabile **nesemnate si impachetate** cu VMProtect / Themida / Enigma / UPX (asa vin aproape toate loaderele) |
| Programe deghizate | un exe cu numele unui program cunoscut (AnyDesk, Discord, Chrome, Steam, NVIDIA, TeamViewer, procese Windows...) trebuie sa fie **semnat de producatorul lui**; altfel e loader redenumit (HIGH). Pentru fisiere sterse se folosesc metadatele Amcache (editorul). Plus: fisier detectat de Defender si rulat, sters cu minute inainte de check (HIGH) |
| Blocate de Windows | jurnalul Code Integrity / Smart App Control pastreaza calea, metadatele si **SHA1/SHA256** fiecarui program sau DLL refuzat, chiar dupa stergere: DLL refuzat in FiveM = injectare blocata (HIGH), driver blocat, program deghizat blocat |
| Hook-uri de injectare | IFEO Debugger/VerifierDlls pe FiveM/GTA, AppInit_DLLs activ |
| Recycle Bin | copia din cos e verificata dupa hash si origine (AnyDesk fals in cos = HIGH); stergerile cu putin inainte de check sunt marcate |
| Sesiuni FiveM | sesiunile de joc reconstituite din logurile CitizenFX + Prefetch + procesul activ; **fiecare executie este plasata fata de joc**: "rulat cu 4 min INAINTE de pornirea FiveM" (tiparul injectorului), "rulat IN TIMPUL sesiunii", "rulat in timpul jocului si sters la scurt timp dupa" (tipar de curatare, severitate crescuta); **sesiuni fara log** (log sters); programe nesemnate **pornite in sesiunea curenta** |
| Integritatea jocului | fisiere din FiveM.app (radacina, `bin`, `citizen`) si din folderul GTA V **adaugate/modificate**, separat de update-uri (update = multe fisiere deodata); un DLL/ASI/Lua modificat **in timpul jocului** = HIGH; foldere `plugins`/`mods` **redenumite** ca sa fie ascunse (ReShade dezactivat este recunoscut si marcat doar context) |
| Urme mici | **PCA** (Win11), **UserAssist**, **MuiCache**, **AppCompat Store**, **ShimCache**, rapoarte **WER** si **crash dump-uri FiveM** (lista de DLL-uri din joc la crash), loguri CitizenFX (doar linii cu nume de cheat) |
| Memoria serviciilor | **PcaSvc / SysMain / DPS**: caile si numele programelor rulate raman in memorie pana la restart, chiar daca fisierul, Prefetch si logurile au fost sterse; **DNS**: domenii de cheat-uri si de licentiere a loaderelor (KeyAuth etc.) |
| Corelare | fiecare program apare **o singura data**, cu toate sursele care l-au vazut (ex: `Surse: PCA, PcaSvc(memorie), DPS(memorie), Prefetch` + "STERGERE confirmata in jurnalul NTFS") |
| Kernel | drivere de cheat/mapper (`iqvw64e`, `dbk64`, `capcom`...), drivere vulnerabile, drivere nesemnate sau din foldere de user, drivere instalate apoi sterse (event 7045), test-signing, blocklist-ul Microsoft de drivere vulnerabile dezactivat (context) |
| Hardware | placi FPGA Xilinx (DMA), Arduino/microcontrolere (aimbot prin mouse emulat) |

## Ce NU colecteaza

- fisiere personale, poze, documente, istoric browser, parole, conturi, mesaje
- screenshot-uri, IP, serial-uri hardware, HWID
- numele userului si al PC-ului sunt mascate (`<user>`, `<pc>`) in raport
- din istoricul PowerShell se raporteaza **doar** liniile cu comenzi anti-forensice, restul nu e citit in raport
- din foldere (Downloads/Desktop/Temp/AppData) se verifica **doar numele** fisierelor executabile/arhive, nu continutul
- din memoria serviciilor Windows se extrag **doar** cai `.exe/.dll/.sys` si domenii care se potrivesc cu lista de cheat-uri; nimic altceva nu iese din scanare
- memoria FiveM nu este citita; pentru FiveM se citesc doar lista de module si lista de unload (`-NoGameMemory` dezactiveaza si asta)

## Cum se citeste raportul (dosar de verificare)

Raportul HTML se deschide automat de pe Desktop. Vezi [exemplu-raport.html](exemplu-raport.html).

| Sectiune | Ce contine |
|---|---|
| 01 Concluzie | **Nivel de risc** (RIDICAT / MODERAT / SCAZUT, scor 0-100), recomandarea pentru staff, motivele principale, validitatea |
| 02 Validitate | daca check-ul poate fi folosit: Administrator, FiveM pornit, fara restart recent, servicii active, Prefetch, jurnal NTFS, Amcache + SRUM citite, lista de hash-uri. Fara admin = **NEVALID** |
| 03 Dovezi cheie | HIGH/MEDIUM grupate pe categorii (Extern, Unload, Injectie, Overlay, Executie, Stergere...) |
| 04 Cronologie | toate urmele cu data, pe zile, inclusiv boot-ul PC-ului si inceputul check-ului |
| 05 Checklist screenshare | pasi concreti generati din dovezi ("Task Manager > Details > X > Open file location", "deschide folderul Y"), bifabili |
| 06 Toate constatarile | filtre pe severitate si categorie, cautare, link-uri directe (F001, F002...) |
| 07 Integritate | **sigiliul** continutului si verificarea lui (INTACT / MODIFICAT), modulele rulate, note |

Scorul de risc: dovezile se aduna per categorie cu plafon, deci 20 de randuri de acelasi tip nu cantaresc cat doua dovezi independente. Fara nicio dovada HIGH, nivelul nu poate fi RIDICAT.

- **HIGH**: dovada directa (cheat rulat/sters, acces la memoria jocului, overlay stream-proof, DLL injectat/descarcat, log golit).
- **MEDIUM**: indiciu care cere explicatii (tool cu uz dublu, excludere Defender, program rulat apoi sters din Downloads).
- **LOW / INFO**: context.

Un rezultat nu e o condamnare automata: parcurgeti checklist-ul si cereti explicatii pentru fiecare HIGH/MEDIUM.

**Integritate:** la final consola afiseaza **ID** si **SIGILIU**. Staff-ul le noteaza in timpul screenshare-ului. In raportul primit, sectiunea 07 trebuie sa arate acelasi sigiliu si starea **INTACT**; orice modificare a constatarilor schimba starea in **MODIFICAT**.

## Recomandari pentru staff

- Cereti jucatorului sa porneasca **FiveM si sa intre pe server** inainte de check, altfel verificarea overlay-urilor, a handle-urilor externe si a DLL-urilor injectate/descarcate din joc nu are ce analiza.
- Cereti sa **nu dea restart** inainte de check: urmele din memoria serviciilor (PcaSvc, DPS, DNS) si lista de unload dispar la restart. Un restart recent apare in raport.
- Rulati prin **Win+R + irm** de pe hostul vostru si comparati amprenta `SCRIPT` din consola cu fisierul oficial.
- Tineti o lista de hash-uri (`-HashList`) si adaugati in ea fiecare cheat confiscat: detectia devine independenta de nume.
- Pentru fiecare HIGH cu `sha1=` in dovada, hash-ul poate fi cautat pe VirusTotal de staff (nu de script).
- Daca apare "Verificare rulata FARA Administrator", check-ul nu e valid.

## Lista de hash-uri: cum o construiti

Pe un PC de staff sau intr-un VM, pentru fiecare cheat confiscat (fisierele NU se ruleaza):

```powershell
.\Add-CheatHash.ps1 -Path .\confiscat\loader.exe -Name "Eulen loader"
.\Add-CheatHash.ps1 -Path .\confiscat -Name "RedEngine" -Recurse
```

Scriptul adauga SHA1 si SHA256 in `hashes.txt` (fara duplicate). Urcati `hashes.txt` pe hostul vostru si
folositi-l la check cu `-HashList`. SHA1 conteaza: Amcache pastreaza SHA1 si pentru fisiere sterse de mult.

## Cum testati detectia pe cheat-uri reale (in VM, niciodata pe PC-ul personal)

1. VM Windows 11 izolat (Hyper-V / VMware), **fara conturi personale**, snapshot curat facut inainte.
2. Instalati FiveM in VM. Copiati in VM cheat-ul confiscat.
3. Rulati cheat-ul cum l-ar rula un jucator (injectare / extern / overlay), apoi faceti ce face un cheater
   inainte de check: unload, stergere, golire Recycle Bin, eventual repornirea serviciilor.
4. Rulati `PCCheck.ps1` ca Administrator, cu `-HashList`. Notati ce a prins si ce NU a prins.
5. Pentru ce n-a prins: numele procesului/DLL-ului/domeniului se adauga in `$CheatKeywords` sau in lista
   de domenii, hash-ul cu `Add-CheatHash.ps1`.
6. Reveniti la snapshot-ul curat dupa fiecare test.

Cheat-urile contin des malware real (stealere de conturi Discord/Steam): nu le rulati niciodata pe
un PC cu conturile voastre.

## Limitari (onest)

- Cheat-urile DMA (hardware pe alt PC) si cele kernel incarcate prin mapper fara urme nu pot fi dovedite complet din user-mode; scriptul cauta urmele lor (drivere, event 7045, FPGA).
- Listele de nume (`$CheatKeywords`, `$ToolKeywords`, drivere) din capul scriptului trebuie actualizate periodic.
- Testat pe Windows 11 build 26300 cu cheat-uri **simulate** (exe/dll de test, handle catre un proces, overlay stream-proof, packer simulat), nu pe cheat-uri reale.
- Codul e public pentru cine il descarca: un developer de cheat-uri poate vedea ce se verifica. Lista de hash-uri si amprenta scriptului reduc avantajul, nu il elimina.
- Sigiliul raportului poate fi recalculat de cine stie ce face; valoarea lui vine din faptul ca staff-ul il noteaza **live**.
- SRUM scrie pe disc o data pe ora, iar Amcache se actualizeaza periodic: un program rulat in ultima ora poate lipsi din ele (dar apare in BAM, Prefetch, PCA si memoria serviciilor).
- Testat pe Windows 11 build 26300 cu cheat-uri **simulate** (exe/dll de test, handle catre un proces, overlay stream-proof, packer simulat), nu pe cheat-uri reale.
- Codul e public pentru cine il descarca: un developer de cheat-uri poate vedea ce se verifica. Lista de hash-uri si amprenta scriptului reduc avantajul, nu il elimina.
- Sigiliul raportului poate fi recalculat de cine stie ce face; valoarea lui vine din faptul ca staff-ul il noteaza **live**.
- SRUM scrie pe disc o data pe ora, iar Amcache se actualizeaza periodic: un program rulat in ultima ora poate lipsi din ele (dar apare in BAM, Prefetch, PCA si memoria serviciilor).
- Un overlay legit (NVIDIA/Medal/Discord) care acopera jocul nu e dovada; hijack-ul real se vede prin DLL injectat in acel proces.
- Prefetch, jurnalul USN si BAM necesita Administrator; fara admin raportul este marcat ca incomplet.
- BAM nu inregistreaza toate programele de consola; Prefetch + USN acopera acele cazuri.
- Executabilele "disparute" prin update de aplicatie (Discord `app-x`, Roblox `version-x`, foldere cu versiune) sunt filtrate automat; un exe sters fara nume de cheat apare MEDIUM daca era in Downloads/Desktop/Documents si LOW daca era in AppData/Temp.
- Partitiile de date (D:, E:) fara jurnal USN sunt normale; doar lipsa jurnalului pe partitia de sistem e semnalata HIGH.
