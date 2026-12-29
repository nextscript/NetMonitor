#pragma once
#include "adapterview.h"
#include "homepage.h"
#include <QJsonObject>
#include <QStackedWidget>

class QLabel; class QLineEdit; class QPushButton; class QTableWidget; class QCheckBox; class QComboBox; class QScrollArea; class QVBoxLayout;

/** Adapter ansehen und einstellen. Änderungen werden gesammelt und erst mit "Übernehmen" angewendet. */
class AdapterPage : public QWidget {
    Q_OBJECT
public:
    explicit AdapterPage(Engine *e, QWidget *parent = nullptr); void openDevices(int index); // Geräte an diesem Adapter, 0: der gewählte
    void showTab(int i);
signals:
    void message(const QString &text, bool error);
    void applied();
protected:
    void showEvent(QShowEvent *) override;
private:
    struct Family { QComboBox *mode, *dnsMode, *metricMode; QLineEdit *ip, *mask, *extra, *gateway, *dns, *mtu, *metric; QLabel *current; };
    void reload(int select = 0);
    void pick(int index);
    int current() const { return m_old.value("index").toInt(); } // value(): operator[] würde einen leeren Eintrag anlegen
    void fill();
    void changed();
    void apply();
    void send(const QJsonArray &changes, std::function<void(const QStringList &errors)> done);
    void askKeep(const QJsonObject &before, const QJsonObject &after, const QStringList &errors);
    void busy(bool on, const QString &text = {});
    QWidget *buildFamily(Family &f, bool v6);
    QJsonObject collect() const;
    void fade();
    HomePage *m_devices; QStackedWidget *m_stack; AdapterView *m_view; QStackedWidget *m_tabs; QTableWidget *m_adv; QWidget *m_body; QVBoxLayout *m_bind; QLineEdit *m_name, *m_find; QLabel *m_title, *m_info, *m_state; QPushButton *m_apply, *m_reset, *m_power, *m_reload, *m_show; std::vector<QPushButton *> m_tabButtons; std::vector<QCheckBox *> m_binds;
    Family m_f[2]{}; QJsonArray m_all; QJsonObject m_old; QHash<QString, QString> m_advNew; bool m_filling = false, m_busy = false, m_loaded = false; QTimer m_sample;
};
