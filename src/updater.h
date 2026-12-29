#pragma once
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QTimer>
#include <memory>

/** Sucht neue Versionen auf GitHub. Angeboten und gestartet wird nur, was mit dem Schlüssel des Projekts unterschrieben ist. */
class Updater : public QObject {
    Q_OBJECT
public:
    struct Offer { QString version, file; qint64 size = 0; QByteArray sha256; QUrl url; };
    explicit Updater(QObject *parent = nullptr);
    static QString current();
    static bool newer(const QString &a, const QString &b);                        // a neuer als b? Nur Zahlen mit Punkten
    static bool verify(const QByteArray &data, const QByteArray &derSignature, const QByteArray &publicKey = key()); // ECDSA P-256 mit SHA-256
    static QByteArray key();
    /** Prüft Beschreibung und Unterschrift; tag ist der Name des Releases. */
    static bool read(const QByteArray &manifest, const QByteArray &signature, const QString &tag, const QString &have, Offer *o, QString *error, const QByteArray &publicKey = key());
    void setAuto(bool on);                                                          // suchen, laden und in einem ruhigen Moment installieren
    void check(bool asked); void install();                                          // install: sofort, sobald geladen
    bool ready() const { return m_ready; } void beat() { if (m_auto && m_ready && !m_busy && quiet && quiet()) launch(); }
    bool busy() const { return m_busy; } const Offer &offer() const { return m_offer; } QString state() const { return m_state; }
    // Feste Adressen statt der GitHub-API: deren Grenze (60 Abfragen je Stunde und IP-Adresse) träfe geteilte Anschlüsse.
    QString base = QStringLiteral("https://github.com/nextscript/NetMonitor/releases"); int wait = 2000; // Pause vor dem nächsten Versuch in ms, wächst
    QUrl page() const { return QUrl(m_offer.version.isEmpty() ? base + "/latest" : base + "/tag/v" + m_offer.version); }
    QByteArray publicKey = key(); // im Test ersetzt
    std::function<bool(const QString &file)> run;                                  // startet den Installer
    std::function<bool()> quiet;                                                    // stört ein Neustart gerade nicht?
    static bool userAway(int seconds);                                              // keine Eingabe, kein Vollbild, keine Präsentation
    static void tidy();                                                             // Ordner früherer Updates entfernen
signals:
    void changed(); void found(); void loaded(); void failed(const QString &text); void installing(); void progress(int percent);
private:
    void get(const QUrl &u, qint64 limit, std::function<void(int, const QByteArray &, const QString &)> done, int tries = 0); struct Load; void fetch(std::shared_ptr<Load> l); int pause(int tries, const QByteArray &retryAfter) const; void say(const QString &t, bool busy); void launch(); void load();
    QNetworkAccessManager m_net; QTimer m_timer; Offer m_offer; QString m_state, m_file; bool m_busy = false, m_asked = false, m_ready = false, m_auto = false, m_now = false; QTimer m_quiet;
};
