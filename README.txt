SMART CARD DEMO – aplicație Java pentru Capitolul 4
=================================================

Scop
----
Demonstrarea autentificării criptografice PKI-AUTH, mecanism existent în
smart cardurile PIV, inclusiv în familia HID Crescendo 4000, în configurația
compatibilă. Nu este un produs nou și nici aplicația oficială HID.

Pornire (Windows)
----------------
1. Extrage complet arhiva ZIP într-un dosar.
2. Instalează Java 17 sau mai nou dacă nu este deja disponibil.
3. Deschide Porneste.bat sau execută din terminal, în dosarul proiectului:
   java -jar SmartCardDemo.jar
Nu este necesar un cititor fizic, acces la internet sau o bibliotecă externă.

Demonstrație recomandată la prezentare
------------------------------------
1. Alege Operator autorizat și apasă Introdu cardul.
2. Apasă Vezi certificatul pentru a arăta certificatul X.509, emitentul și
   cheia publică. Cheia privată nu este afișată.
3. Introdu PIN-ul 123456 și apasă Autentifică. Urmărește cele 7 etape.
   Rezultat: ACCES PERMIS la stația de monitorizare (reprezentare virtuală).
4. Opțional: apasă Testează retransmisia. Semnătura anterioară este verificată
   față de o provocare nouă; verificarea eșuează.
5. Autentifică-te cu PIN-ul 000000. Accesul este refuzat. După trei PIN-uri
   greșite consecutive cardul virtual este blocat; PIN-ul corect nu îl deblochează.
6. Scoate cardul. Încearcă autentificarea fără card: acces refuzat.
7. Introdu Vizitator fără permisiune, cu PIN 123456. Certificatul și semnătura
   sunt valide, dar accesul este refuzat: identitatea nu este autorizată.
8. Scoate cardul și introdu Card extern. Certificatul nu este emis de CA de
   încredere, deci autentificarea este respinsă înainte de verificarea PIN-ului.
9. Resetează laboratorul doar pentru a repeta demonstrația de la început.

Ce se execută efectiv
--------------------
- Java Cryptography Architecture: RSA-2048, SHA256withRSA, SecureRandom.
- Certificate X.509 de laborator, semnate de o CA de laborator RSA-3072
  (operator și vizitator). Cardul extern are certificat autofirmat.
- Validarea PKIX a lanțului direct către CA configurată, verificarea
  valabilității și a utilizărilor cheii. Autoritatea privată nu este distribuită.
- Provocare aleatoare de 32 octeți la fiecare autentificare; semnare și
  verificare reale, nu rezultate prestabilite.
- Autorizare pe baza amprentei certificatului operatorului înregistrat.

Limite explicite
----------------
Cardul, cititorul, PIN-ul, blocarea și stația industrială sunt virtuale.
Cheile de test sunt în fișiere PKCS#12 incluse în aplicație, nu în hardware.
PIN-ul este intenționat public pentru laborator; izolarea cheii este numai
logică (în clasa VirtualCard), nu rezistentă la extragere. Resetarea reface
starea de laborator, nu reprezintă o procedură reală de deblocare PIV.
Nu sunt implementate APDU/PC-SC, conectarea la HID, revocarea CRL/OCSP,
profilul federal PIV complet, FIDO2, controlul ușilor, rețele industriale sau
un SCADA real. Nu este o implementare certificată sau destinată producției.

Structură
---------
SmartCardDemo.jar       – aplicația executabilă (Java 17+)
src/SmartCardDemo.java  – codul sursă (interfață Swing + motor criptografic)
resources/             – certificate și chei exclusiv de laborator
Porneste.bat           – lansator Windows
Compileaza.bat         – recompilare cu JDK 17+
Teste.txt              – rezultatul testelor automate

Recompilare (JDK 17+)
--------------------
Compileaza.bat sau comenzile:
  mkdir build
  javac -encoding UTF-8 --release 17 -d build src/SmartCardDemo.java
  jar --create --file SmartCardDemo.jar --main-class SmartCardDemo -C build . -C resources .
  java -jar SmartCardDemo.jar --self-test

Surse (numerotarea existentă din documentul v2)
---------------------------------------------
[3] NIST FIPS 201-3, secțiunea 6.2.3.1, PKI-AUTH:
    https://pages.nist.gov/FIPS201/authentication/
[10] NIST SP 800-73pt2-5, interfața de comenzi PIV:
    https://csrc.nist.gov/pubs/sp/800/73/pt2/5/final
[11] NIST SP 800-78-5, algoritmi și dimensiuni de chei PIV:
    https://csrc.nist.gov/pubs/sp/800/78/5/final
[13] HID Crescendo API, documentația familiei Crescendo 4000:
    https://docs.hidglobal.com/crescendo/api/home.htm
    Subpagini: PKI Object Overview, PIV VERIFY PIN, GENERAL AUTHENTICATE:
    https://docs.hidglobal.com/crescendo/api/c4000/pki-overview.htm
    https://docs.hidglobal.com/crescendo/api/c4000/piv-verify-pin.htm
    https://docs.hidglobal.com/crescendo/api/c4000/general-authenticate.htm
Numerotarea rămâne cea din proiectul v2; subpaginile HID detaliază [13].
