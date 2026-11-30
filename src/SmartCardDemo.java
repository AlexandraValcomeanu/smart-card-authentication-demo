import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;
import java.io.*;
import java.security.*;
import java.security.cert.*;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import com.formdev.flatlaf.FlatLightLaf;

/** Demonstrator educational PKI-AUTH, fara dependinte externe. */
public class SmartCardDemo {
    private static final String ALGORITHM = "SHA256withRSA";
    private static final char[] STORE_PASSWORD = "DemoStore2026".toCharArray();
    private static final SecureRandom RNG = new SecureRandom();
    private static final String[] STEPS = {"Detectarea cardului", "Validarea certificatului X.509", "Verificarea PIN-ului", "Generarea provocării aleatoare", "Semnarea în cardul virtual", "Verificarea semnăturii", "Decizia de acces"};
    private static final Color NAVY = new Color(22, 38, 60), BLUE = new Color(100, 160, 200), BG = new Color(239, 244, 249), INK = new Color(34, 49, 65), GREEN = new Color(17, 114, 75), RED = new Color(174, 48, 47), MUTED = new Color(99, 114, 130);

    // Componenta cardului virtual: cheia privata nu este returnata prin interfata publica.
    // Nu este o limita hardware de securitate: toate datele exista in procesul Java.
    static final class VirtualCard {
        final String label;
        private final PrivateKey key;
        final X509Certificate certificate;
        private int attempts = 3;
        private boolean activated;
        VirtualCard(String label, String resource) throws Exception {
            this.label = label;
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream in = resource(resource)) { store.load(in, STORE_PASSWORD); }
            key = (PrivateKey) store.getKey("card", STORE_PASSWORD);
            certificate = (X509Certificate) store.getCertificate("card");
        }
        int attempts() { return attempts; }
        void deactivate() { activated = false; }
        boolean verifyPin(char[] pin) {
            deactivate();
            if (attempts == 0) return false;
            char[] expected = {'1','2','3','4','5','6'}; // PIN de laborator, nu de productie
            boolean correct = Arrays.equals(pin, expected);
            Arrays.fill(expected, '\0');
            if (correct) { attempts = 3; activated = true; }
            else attempts--;
            return correct;
        }
        byte[] sign(byte[] challenge) throws GeneralSecurityException {
            if (!activated) throw new GeneralSecurityException("PIN neverificat: cheia este indisponibilă.");
            // Politica demonstratorului: o activare pentru o singura semnatura.
            activated = false;
            Signature signer = Signature.getInstance(ALGORITHM);
            signer.initSign(key);
            signer.update(challenge);
            return signer.sign();
        }
    }

    interface Trace { void step(int index, boolean ok, String detail); }
    record Result(boolean allowed, String message) {}
    record Proof(byte[] challenge, byte[] signature, X509Certificate certificate) {}

    // Componenta sistemului informatic: are doar certificatul CA si identitatea autorizata.
    static final class Verifier {
        private final X509Certificate root;
        private final byte[] authorizedFingerprint;
        private Proof previousProof;
        Verifier() throws Exception {
            root = readCertificate("ca.cer");
            authorizedFingerprint = fingerprint(readCertificate("authorized.cer"));
        }
        void validateCertificate(X509Certificate cert) throws GeneralSecurityException {
            root.checkValidity();
            cert.checkValidity();
            if (cert.getBasicConstraints() != -1) throw new CertificateException("Certificatul nu este de utilizator.");
            boolean[] usage = cert.getKeyUsage();
            if (usage == null || !usage[0]) throw new CertificateException("Lipsește utilizarea digitalSignature.");
            java.util.List<String> eku = cert.getExtendedKeyUsage();
            if (eku == null || !eku.contains("1.3.6.1.5.5.7.3.2")) throw new CertificateException("Lipsește utilizarea clientAuth.");
            CertPath path = CertificateFactory.getInstance("X.509").generateCertPath(java.util.List.of(cert));
            PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            // Laborator offline: CRL/OCSP si politicile federale PIV nu sunt implementate.
            params.setRevocationEnabled(false);
            CertPathValidator.getInstance("PKIX").validate(path, params);
        }
        Result authenticate(VirtualCard card, char[] pin, Trace trace) {
            try {
                if (card == null) { trace.step(0, false, "Cititorul virtual este gol."); return deny(trace, "Introduceți un smart card."); }
                card.deactivate();
                trace.step(0, true, card.label + " detectat; aplicație PKI/PIV modelată.");
                try { validateCertificate(card.certificate); }
                catch (GeneralSecurityException ex) { trace.step(1, false, "Certificatul nu a trecut validarea PKIX: " + ex.getMessage()); return deny(trace, "Certificat neacceptat."); }
                trace.step(1, true, "Certificat valid, emis de CA de laborator. Verificare PKIX reală (fără revocare).");
                if (!card.verifyPin(pin)) {
                    String msg = card.attempts() == 0 ? "Card blocat: limita de 3 încercări a fost atinsă." : "PIN incorect. Încercări rămase: " + card.attempts();
                    trace.step(2, false, msg); return deny(trace, msg);
                }
                trace.step(2, true, "PIN corect; operația cu cheia privată este activată.");
                byte[] challenge = challenge();
                trace.step(3, true, "Nonce nou (32 octeți): " + hex(challenge));
                byte[] signature = card.sign(challenge);
                trace.step(4, true, "RSA-2048 / SHA-256; semnătură: " + signature.length + " octeți. Numai semnătura este returnată.");
                boolean valid = verify(card.certificate, challenge, signature);
                trace.step(5, valid, valid ? "Semnătura corespunde provocării și cheii publice din certificat." : "Semnătura nu este validă.");
                if (!valid) return deny(trace, "Dovadă criptografică nevalidă.");
                previousProof = new Proof(challenge, signature, card.certificate);
                if (!MessageDigest.isEqual(authorizedFingerprint, fingerprint(card.certificate))) return deny(trace, "Identitate autentică, dar fără drept de acces la stația industrială.");
                trace.step(6, true, "Identitatea operatorului figurează în lista de acces.");
                return new Result(true, "Operator autentificat — acces la stația de monitorizare permis.");
            } catch (GeneralSecurityException ex) {
                return deny(trace, "Eroare criptografică: " + ex.getMessage());
            } finally {
                Arrays.fill(pin, '\0');
                if (card != null) card.deactivate();
            }
        }
        Result replay(Trace trace) {
            if (previousProof == null) return deny(trace, "Efectuați mai întâi o autentificare cu semnătură validă.");
            try {
                // Provocarea veche nu este acceptata intr-o sesiune noua.
                byte[] fresh = challenge();
                trace.step(3, true, "Nonce anterior: " + hex(previousProof.challenge()) + "\nNonce nou: " + hex(fresh));
                trace.step(4, true, "Test: se reutilizează semnătura anterioară, fără a solicita cardului una nouă.");
                boolean valid = verify(previousProof.certificate(), fresh, previousProof.signature());
                trace.step(5, valid, valid ? "Rezultat neașteptat; test întrerupt." : "Semnătura veche NU corespunde provocării noi.");
                return deny(trace, "Test de retransmisie: acces refuzat.");
            } catch (GeneralSecurityException ex) { return deny(trace, "Eroare: " + ex.getMessage()); }
        }
        private Result deny(Trace trace, String msg) { trace.step(6, false, msg); return new Result(false, msg); }
        boolean hasProof() { return previousProof != null; }
    }

    static byte[] challenge() { byte[] nonce = new byte[32]; RNG.nextBytes(nonce); return nonce; }
    static boolean verify(X509Certificate cert, byte[] challenge, byte[] sig) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(cert.getPublicKey()); verifier.update(challenge); return verifier.verify(sig);
    }
    static byte[] fingerprint(X509Certificate cert) throws GeneralSecurityException { return MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()); }
    static String hex(byte[] bytes) { return HexFormat.of().withUpperCase().formatHex(bytes); }
    static InputStream resource(String name) throws IOException {
        InputStream in = SmartCardDemo.class.getResourceAsStream("/" + name);
        if (in == null) throw new FileNotFoundException(name);
        return in;
    }
    static X509Certificate readCertificate(String name) throws Exception {
        try (InputStream in = resource(name)) { return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in); }
    }
    static VirtualCard[] cards() throws Exception {
        return new VirtualCard[]{new VirtualCard("Operator autorizat", "operator.p12"), new VirtualCard("Vizitator fără permisiune", "visitor.p12"), new VirtualCard("Card extern (CA neacceptată)", "external.p12")};
    }

    static final class DemoWindow extends JFrame {
        VirtualCard[] cards;
        VirtualCard inserted;
        Verifier verifier;
        final JComboBox<String> profile = new JComboBox<>(new String[]{"Operator autorizat", "Vizitator fără permisiune", "Card extern (neacceptat)"});
        final JLabel reader = new JLabel(), retries = new JLabel(), verdict = new JLabel(), station = new JLabel();
        final JPasswordField pin = new JPasswordField(12);
        final JButton insert = button("Introdu cardul", false), eject = button("Scoate cardul", false), auth = button("Autentifică", true), cert = button("Vezi certificatul", false), replay = button("Testează retransmisia", false), reset = button("Resetează laboratorul", false);
        final JLabel[] marks = new JLabel[STEPS.length];
        final JTextArea log = new JTextArea();
        DemoWindow() throws Exception {
            setTitle("Smart Card | PKI-AUTH");
            setIconImage(new ImageIcon(
                    getClass().getResource("/icon.png")
            ).getImage());
            cards = cards(); verifier = new Verifier();
            setDefaultCloseOperation(EXIT_ON_CLOSE); setMinimumSize(new Dimension(990, 700)); setSize(1120, 765); setLocationRelativeTo(null);
            JPanel main = new JPanel(new BorderLayout(0, 12)); main.setBackground(BG); main.setBorder(new EmptyBorder(15, 20, 12, 20)); setContentPane(main);
            JPanel header = new JPanel(new BorderLayout());
            header.setBackground(new Color(100, 160, 200));
            header.setBorder(new EmptyBorder(15, 19, 15, 19));
            header.setPreferredSize(new Dimension(0, 85));
            JLabel title = label("Autentificare securizată cu smart card",
                    24, Font.BOLD, Color.WHITE);

            title.setHorizontalAlignment(SwingConstants.CENTER);
            title.setVerticalAlignment(SwingConstants.CENTER);
            header.add(title, BorderLayout.CENTER);
            main.add(header, BorderLayout.NORTH);
            JPanel body = new JPanel(new BorderLayout(12, 0)); body.setOpaque(false); main.add(body, BorderLayout.CENTER);
            JPanel left = panel(); left.setPreferredSize(new Dimension(328, 0)); left.setLayout(new BoxLayout(left, BoxLayout.Y_AXIS)); body.add(left, BorderLayout.WEST);
            section(left, "1  |  Cititor virtual");
            addItem(left, label("Alege cardul de laborator", 13, Font.PLAIN, MUTED)); profile.setMaximumSize(new Dimension(1000, 34)); profile.setAlignmentX(LEFT_ALIGNMENT); left.add(profile); gap(left, 9);
            JPanel readButtons = new JPanel(new GridLayout(1, 2, 6, 0)); readButtons.setOpaque(false); readButtons.add(insert); readButtons.add(eject); addItem(left, readButtons); gap(left, 12);
            reader.setFont(new Font("Segoe UI", Font.BOLD, 13)); addItem(left, reader); gap(left, 5); retries.setForeground(MUTED); addItem(left, retries); gap(left, 8); addItem(left, cert);
            gap(left, 20); section(left, "2  |  Activarea cardului");
            addItem(left, label("PIN demonstrativ: 123456 (toate cardurile)", 12, Font.PLAIN, MUTED)); gap(left, 5); pin.setFont(new Font("Segoe UI", Font.PLAIN, 17)); pin.setMaximumSize(new Dimension(1000, 35)); pin.setAlignmentX(LEFT_ALIGNMENT); left.add(pin); gap(left, 9); addItem(left, auth);
            gap(left, 20); section(left, "3  |  Stație industrială");
            station.setOpaque(true); station.setBorder(new EmptyBorder(12, 9, 12, 9)); station.setFont(new Font("Segoe UI", Font.BOLD, 13)); addItem(left, station);
            gap(left, 16); addItem(left, replay); gap(left, 7); addItem(left, reset); left.add(Box.createVerticalGlue());
            JPanel right = panel(); right.setLayout(new BorderLayout(0, 10)); body.add(right, BorderLayout.CENTER);
            JPanel top = new JPanel(new BorderLayout(0, 9)); top.setOpaque(false); top.add(label("Fluxul de autentificare", 19, Font.BOLD, NAVY), BorderLayout.NORTH);
            JPanel steps = new JPanel(new GridLayout(STEPS.length, 1, 0, 3)); steps.setOpaque(false);
            for (int i = 0; i < STEPS.length; i++) {
                JPanel row = new JPanel(new BorderLayout(8, 0)); row.setBackground(new Color(244, 247, 251)); row.setBorder(new EmptyBorder(5, 9, 5, 9));
                row.add(label((i+1) + ".  " + STEPS[i], 13, Font.PLAIN, INK), BorderLayout.CENTER);
                marks[i] = label("—", 12, Font.BOLD, MUTED); row.add(marks[i], BorderLayout.EAST); steps.add(row);
            }
            top.add(steps, BorderLayout.CENTER); verdict.setOpaque(true); verdict.setBorder(new EmptyBorder(9, 10, 9, 10)); verdict.setFont(new Font("Segoe UI", Font.BOLD, 14)); top.add(verdict, BorderLayout.SOUTH); right.add(top, BorderLayout.NORTH);
            JPanel journal = new JPanel(new BorderLayout(0, 5)); journal.setOpaque(false); journal.add(label("Jurnal tehnic — rezultate calculate în timp real", 14, Font.BOLD, NAVY), BorderLayout.NORTH);
            log.setEditable(false); log.setLineWrap(true); log.setWrapStyleWord(true); log.setFont(new Font("Monospaced", Font.PLAIN, 12)); log.setBackground(new Color(250, 252, 254)); log.setForeground(INK); log.setMargin(new Insets(8, 8, 8, 8)); journal.add(new JScrollPane(log), BorderLayout.CENTER); right.add(journal, BorderLayout.CENTER);
            insert.addActionListener(e -> { inserted = cards[profile.getSelectedIndex()]; inserted.deactivate(); pin.setText(""); clear(); updateReader(); append("Card introdus: " + inserted.label); });
            eject.addActionListener(e -> { if (inserted != null) inserted.deactivate(); inserted = null; pin.setText(""); clear(); updateReader(); append("Card scos. Sesiunea demonstrativă a fost închisă."); });
            auth.addActionListener(e -> authenticate()); pin.addActionListener(e -> authenticate()); cert.addActionListener(e -> showCertificate());
            replay.addActionListener(e -> { clear(); showResult(verifier.replay(this::step)); updateReader(); });
            reset.addActionListener(e -> { try { cards = cards(); verifier = new Verifier(); inserted = null; profile.setSelectedIndex(0); pin.setText(""); clear(); updateReader(); append("Laborator resetat. Contoarele virtuale au fost refăcute."); } catch (Exception ex) { JOptionPane.showMessageDialog(this, ex.toString()); } });
            clear(); updateReader(); append("Alegeți un card, introduceți-l și autentificați-vă cu PIN-ul demonstrativ.");
        }
        void authenticate() { clear(); char[] p = pin.getPassword(); pin.setText(""); showResult(verifier.authenticate(inserted, p, this::step)); updateReader(); }
        void clear() { for (JLabel m : marks) { m.setText("—"); m.setForeground(MUTED); } log.setText(""); verdict.setText("ÎN AȘTEPTARE"); verdict.setBackground(new Color(230, 237, 246)); verdict.setForeground(NAVY); station.setText("ACCES BLOCAT"); station.setBackground(new Color(253, 237, 237)); station.setForeground(RED); }
        void updateReader() { reader.setText(inserted == null ? "Stare: niciun card introdus" : "Stare: card detectat"); reader.setForeground(inserted == null ? MUTED : GREEN); retries.setText(inserted == null ? "Încercări PIN: —" : "Încercări PIN rămase: " + inserted.attempts()); profile.setEnabled(inserted == null); insert.setEnabled(inserted == null); eject.setEnabled(inserted != null); cert.setEnabled(inserted != null); replay.setEnabled(verifier.hasProof()); }
        void step(int i, boolean ok, String detail) { marks[i].setText(ok ? "OK" : "RESPINS"); marks[i].setForeground(ok ? GREEN : RED); append((i+1) + ". " + STEPS[i] + " — " + detail); }
        void append(String s) { log.append("[" + LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")) + "] " + s + "\n\n"); log.setCaretPosition(log.getDocument().getLength()); }
        void showResult(Result r) { verdict.setText(r.allowed() ? "ACCES PERMIS" : "ACCES RESPINS"); verdict.setBackground(r.allowed() ? new Color(226, 246, 235) : new Color(253, 232, 232)); verdict.setForeground(r.allowed() ? GREEN : RED); station.setText(r.allowed() ? "MONITORIZARE DEBLOCATĂ" : "ACCES BLOCAT"); station.setForeground(r.allowed() ? GREEN : RED); station.setBackground(r.allowed() ? new Color(226, 246, 235) : new Color(253, 232, 232)); append("REZULTAT: " + r.message()); }
        void showCertificate() {
            if (inserted == null) return;
            try {
                X509Certificate c = inserted.certificate;
                JTextArea text = new JTextArea("Certificat X.509 de laborator\n\nSubiect: " + c.getSubjectX500Principal() + "\nEmitent: " + c.getIssuerX500Principal() + "\nSerie: " + c.getSerialNumber().toString(16).toUpperCase() + "\nValabil de la: " + c.getNotBefore() + "\nValabil până la: " + c.getNotAfter() + "\nCheie publică: RSA 2048 biți\nAmprentă SHA-256:\n" + hex(fingerprint(c)) + "\n\nCheia privată nu este afișată. Certificatul este public.", 13, 61);
                text.setFont(new Font("Monospaced", Font.PLAIN, 12)); text.setEditable(false); text.setLineWrap(true); text.setWrapStyleWord(true); JOptionPane.showMessageDialog(this, new JScrollPane(text), "Certificat digital", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception e) { JOptionPane.showMessageDialog(this, e.toString()); }
        }
    }
    static JPanel panel() { JPanel p = new JPanel(); p.setBackground(Color.WHITE); p.setBorder(new CompoundBorder(new LineBorder(new Color(216, 226, 237)), new EmptyBorder(14, 14, 14, 14))); return p; }
    static JLabel label(String s, int size, int style, Color c) { JLabel l = new JLabel(s); l.setFont(new Font("Segoe UI", style, size)); l.setForeground(c); return l; }
    static JButton button(String s, boolean primary) { JButton b = new JButton(s); b.setFont(new Font("Segoe UI", Font.BOLD, 13)); b.setMargin(new Insets(7, 9, 7, 9)); if (primary) { b.setBackground(BLUE); b.setForeground(Color.WHITE); b.setOpaque(true); } return b; }
    static void gap(JPanel p, int px) { p.add(Box.createVerticalStrut(px)); }
    static void addItem(JPanel p, JComponent c) { c.setAlignmentX(Component.LEFT_ALIGNMENT); if (c instanceof JButton || c instanceof JPanel || c.isOpaque()) c.setMaximumSize(new Dimension(1000, c.getPreferredSize().height)); p.add(c); }
    static void section(JPanel p, String s) { addItem(p, label(s, 17, Font.BOLD, NAVY)); gap(p, 9); }

    static void check(boolean ok, String text) { if (!ok) throw new AssertionError(text); System.out.println("PASS: " + text); }
    static void selfTest() throws Exception {
        VirtualCard[] cards = cards(); Verifier v = new Verifier(); Trace quiet = (i, ok, d) -> {};
        check(!v.authenticate(null, "123456".toCharArray(), quiet).allowed(), "No card rejected");
        check(v.authenticate(cards[0], "123456".toCharArray(), quiet).allowed(), "Trusted authorized card + correct PIN accepted");
        check(!v.replay(quiet).allowed(), "Replay rejected");
        Proof old = v.previousProof;
        check(verify(old.certificate(), old.challenge(), old.signature()), "Original challenge verifies");
        byte[] modified = old.challenge().clone(); modified[0] ^= 1;
        check(!verify(old.certificate(), modified, old.signature()), "Modified challenge rejected by actual RSA verification");
        check(!v.authenticate(cards[1], "123456".toCharArray(), quiet).allowed(), "Trusted visitor lacks authorization");
        check(!v.authenticate(cards[2], "123456".toCharArray(), quiet).allowed(), "Untrusted self-signed certificate rejected");
        for (int i=0; i<3; i++) check(!v.authenticate(cards[0], "000000".toCharArray(), quiet).allowed() && cards[0].attempts()==2-i, "Wrong PIN attempt " + (i+1));
        check(!v.authenticate(cards[0], "123456".toCharArray(), quiet).allowed(), "Correct PIN after blocking rejected");
        check(v.authenticate(cards()[0], "123456".toCharArray(), quiet).allowed(), "Fresh lab state works");
        try { cards[1].sign(challenge()); throw new AssertionError("Signing without PIN unexpectedly succeeded"); } catch (GeneralSecurityException expected) { System.out.println("PASS: Signing without PIN refused"); }
    }
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("--self-test")) { selfTest(); return; }
        FlatLightLaf.setup();
        UIManager.put("Button.background", new Color(215, 235, 248));
        UIManager.put("Button.foreground", new Color(22, 38, 60));
        UIManager.put("Button.hoverBackground", new Color(190, 220, 240));
        UIManager.put("Button.pressedBackground", new Color(170, 205, 230));
        UIManager.put("Button.arc", 12);
        UIManager.put("Component.arc", 12);
        UIManager.put("TextComponent.arc", 12);
        UIManager.put("Component.focusWidth", 1);
        UIManager.put("ScrollBar.width", 10);
        SwingUtilities.invokeLater(() -> { try { new DemoWindow().setVisible(true); } catch (Exception e) { JOptionPane.showMessageDialog(null, e.toString(), "Eroare la pornire", JOptionPane.ERROR_MESSAGE); e.printStackTrace(); } });
    }
}
