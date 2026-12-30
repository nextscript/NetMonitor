#pragma once
#include "dnstest.h"
#include "linepage.h"

class QCheckBox; class QLineEdit; class QFrame;

/** Weg der Testabfragen: PC, DNS-Server, Testdienst. Jeder Punkt ist eine echte Abfrage; fehlerhafte Antworten hält der Resolver auf, wenn er prüft. */
class DnsPathView : public AnimView {
public:
    DnsPathView() { setFixedHeight(112); }
    void clear() { m_dots.clear(); } void sent(int id, const QString &variant) { if (!m_calm && isVisible()) m_dots.push_back({id, !variant.isEmpty() && variant != "home", variant == "home"}); } void answered(int id, int check, double ms); QString middle, right; int seen = 0; bool busy = false;
protected:
    void step(double dt) override; void paintEvent(QPaintEvent *) override;
private:
    struct Dot { int id; bool bad, home; double x = 0; bool back = false; int check = 0; double ms = -1, fade = 0; }; std::vector<Dot> m_dots; double m_hit = 1;
};
class DnsTestPage : public QWidget {
    Q_OBJECT
public:
    explicit DnsTestPage(Engine *e); void demo();
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override;
private:
    void show(); void begin(); void store(); void save(bool binary);
    Engine *m_e; DnsTest m_test; DnsPathView *m_path; QPushButton *m_start, *m_copy, *m_json, *m_csv, *m_reset, *m_adopt; QComboBox *m_mode; QCheckBox *m_meta, *m_mask; QLineEdit *m_expected; QLabel *m_note, *m_state, *m_vpn, *m_ip, *m_tiles[4], *m_heads[4], *m_leak, *m_sec, *m_localNote; QFrame *m_third, *m_cards[2]; QTableWidget *m_local, *m_resolvers, *m_cases;
};
