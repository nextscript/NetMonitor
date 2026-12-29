#pragma once
#include "linepage.h"
#include "winsys.h"
#include <QAbstractTableModel>
class QCheckBox; class QButtonGroup; class QHBoxLayout; class QComboBox; class QLabel; class QLineEdit; class QTableWidget; class QTableView; class QSortFilterProxyModel;

/** Was Windows an Namen im Gedächtnis hat. */
class DnsCachePage : public QWidget {
    Q_OBJECT
public:
    explicit DnsCachePage(QWidget *parent = nullptr); ~DnsCachePage() override { if (m_reader) m_reader->wait(); } void demo();
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override { if (m_v.empty()) load(); }
private:
    void load(); void fill(); QString current() const; QTableWidget *m_table; QLabel *m_count; QLineEdit *m_find; QComboBox *m_type; QCheckBox *m_hosts; QPushButton *m_reload; std::vector<winsys::DnsEntry> m_v; std::unique_ptr<QThread> m_reader;
};
/** Offene Sockets mit TCP-Zustand. */
class SocketModel : public QAbstractTableModel {
    Q_OBJECT
public:
    struct Row { ConnRow c; QString exe, path, host; }; enum { Program, Pid, Proto, Local, Remote, Host, State, Columns };
    void set(std::vector<Row> v); const Row &row(int i) const { return m_v[size_t(i)]; } static QString stateName(int s); static QString stateHint(int s);
    int rowCount(const QModelIndex &p = {}) const override { return p.isValid() ? 0 : int(m_v.size()); } int columnCount(const QModelIndex & = {}) const override { return Columns; } QVariant data(const QModelIndex &i, int role) const override; QVariant headerData(int s, Qt::Orientation o, int role) const override;
private:
    std::vector<Row> m_v;
};
class SocketPage : public QWidget {
    Q_OBJECT
public:
    explicit SocketPage(Engine *e);
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override { load(); m_timer.start(2000); } void hideEvent(QHideEvent *) override { m_timer.stop(); }
private:
    void load(); void menu(const QPoint &p); Engine *m_e; SocketModel m_model; QSortFilterProxyModel *m_filter; QTableView *m_table; QLabel *m_sum; QLineEdit *m_find; QComboBox *m_state; QCheckBox *m_hold; QTimer m_timer;
};
/** Verkehr, oben Download, unten Upload: eine Sekunde in Millisekunden oder die Übersicht über einen Zeitraum. */
class BurstView : public QWidget {
public:
    BurstView() { setMinimumHeight(150); } void set(const burst::Second *d, const burst::Second *u, double limitDown, double limitUp, int from = -1, int ms = 0, bool out = false);
    struct Mark { quint64 id; brief::Type type; qint64 from, to; }; void overview(const brief::Traffic *t, qint64 from, qint64 to, double limitDown, double limitUp, std::vector<Mark> marks); std::function<void(quint64)> clicked;
    static constexpr double Left = 96, Right = 8; static QColor color(brief::Type t); static QString symbol(brief::Type t);
protected:
    void paintEvent(QPaintEvent *) override; void mousePressEvent(QMouseEvent *e) override; void mouseMoveEvent(QMouseEvent *e) override;
private:
    double x(qint64 t) const { return Left + (width() - Right - Left) * double(t - m_begin) / double(std::max<qint64>(1, m_end - m_begin)); } quint64 hit(const QPointF &p) const; burst::Second m_v[2]{}; double m_limit[2]{}; int m_from = -1, m_ms = 0; bool m_out = false; const brief::Traffic *m_t = nullptr; qint64 m_begin = 0, m_end = 0; std::vector<Mark> m_marks;
};
/** Antwortzeiten der Feinmessung auf derselben Zeitachse: ein Punkt je Antwort, nichts dazwischen. */
class ReplyView : public QWidget {
public:
    ReplyView() { rows(1); } void set(const brief::Analyzer *a, const FineProbe *f, qint64 from, qint64 to, qint64 markFrom = 0, qint64 markTo = 0);
protected:
    void paintEvent(QPaintEvent *) override;
private:
    void rows(int n) { setFixedHeight(std::max(1, n) * 30 + 6); } const brief::Analyzer *m_a = nullptr; bool m_run = false; qint64 m_begin = 0, m_end = 1, m_mark[2]{};
};
class BurstPage : public QWidget {
    Q_OBJECT
public:
    explicit BurstPage(Engine *e); void demo();
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override; void hideEvent(QHideEvent *e) override;
private:
    void limits(); void fill(); void fillTable(); void fillFine(); void plan(); void begin(); void pick(quint64 id); stab::Settings wanted() const; bool outageFor(const brief::Event &e) const;
    Engine *m_e; BurstView *m_view; ReplyView *m_replies; QTableWidget *m_table; QLabel *m_now, *m_what, *m_text, *m_period, *m_state, *m_rate, *m_targets; QComboBox *m_least, *m_interval, *m_minutes; QPushButton *m_chips[brief::Types + 1], *m_start; QWidget *m_setup; QHBoxLayout *m_hosts; std::vector<QCheckBox *> m_boxes; QButtonGroup *m_spans; QTimer m_timer;
    int m_span = 60000, m_types = (1 << brief::Types) - 1; quint64 m_picked = 0, m_version = ~0ull; int m_shown = -1; bool m_filling = false;
};
