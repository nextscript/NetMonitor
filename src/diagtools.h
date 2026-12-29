#pragma once
#include "linepage.h"
#include "winsys.h"
#include <QAbstractTableModel>
class QCheckBox; class QComboBox; class QLabel; class QLineEdit; class QTableWidget; class QTableView; class QSortFilterProxyModel;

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
    void load(); void fill(); QString current() const; QTableWidget *m_table; QLabel *m_count; QLineEdit *m_find; QComboBox *m_type; QPushButton *m_reload; std::vector<winsys::DnsEntry> m_v; std::unique_ptr<QThread> m_reader;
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
/** Eine Sekunde in Millisekunden: oben Download, unten Upload. */
class BurstView : public QWidget {
public:
    BurstView() { setMinimumHeight(220); } void set(const burst::Second *d, const burst::Second *u, double limitDown, double limitUp, int from = -1, int ms = 0, bool out = false);
protected:
    void paintEvent(QPaintEvent *) override;
private:
    burst::Second m_v[2]{}; double m_limit[2]{}; int m_from = -1, m_ms = 0; bool m_out = false;
};
class BurstPage : public QWidget {
    Q_OBJECT
public:
    explicit BurstPage(Engine *e);
protected:
    void showEvent(QShowEvent *) override { limits(); fill(); }
private:
    void limits(); void fill(); Engine *m_e; BurstView *m_view; QTableWidget *m_table; QLabel *m_now, *m_what; QComboBox *m_least; qint64 m_top = -1, m_picked = 0; size_t m_n = 0; bool m_filling = false;
};
