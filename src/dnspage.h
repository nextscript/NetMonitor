#pragma once
#include "dnsviews.h"
#include "engine.h"
#include <QDialog>
#include <QPointer>
#include <QTimer>
class QBoxLayout; class QButtonGroup; class QCheckBox; class QComboBox; class QLabel; class QLineEdit; class QPushButton; class QScrollArea; class QSpinBox; class QStackedWidget; class QVBoxLayout; class Switch;
namespace dnsui { class Table; class Sign; }

/** Ein Reiter der Seite. refresh() läuft beim Anzeigen und bei jeder Meldung des Dienstes, solange der Reiter sichtbar ist. */
class DnsTab : public QWidget {
    Q_OBJECT
public:
    explicit DnsTab(Engine *e); virtual void refresh() = 0; void queryMenu(const QJsonObject &entry, const QPoint &at);
    void addRule(const QString &domain, bool allow, int minutes = 0); void explainName(const QString &name);
signals:
    void message(const QString &text, bool error); void firewallWanted(const QString &path); void trafficWanted(const QString &name); void adaptersWanted(); void tabWanted(int i); void widgetWanted(bool on);
protected:
    void showEvent(QShowEvent *) override { refresh(); } DnsLink &link() const { return m_e->dns; } void send(const QJsonObject &patch, std::function<void()> then = {}); void replace(const QString &list, const QString &id, const QJsonObject &item); void searcher(QVBoxLayout *to); // leer: entfernen
    Engine *m_e;
};
class DnsDashboard : public DnsTab {
    Q_OBJECT
public:
    explicit DnsDashboard(Engine *e); void refresh() override;
protected:
    void resizeEvent(QResizeEvent *e) override; void showEvent(QShowEvent *e) override { m_ticks = 0; DnsTab::showEvent(e); }
private:
    void toggle(bool on); void fillStats(); struct Tile { QLabel *value, *extra, *sub; }; Tile tile(QBoxLayout *to, int sign, const QColor &c, const QString &name); Switch *option(QVBoxLayout *to, int sign, const QString &name, const QString &hint, const char *key);
    QBoxLayout *m_mid, *m_low, *m_tiles[2]; dnsui::Sign *m_shield, *m_dot, *m_listDot; Switch *m_on, *m_filter, *m_prefetch, *m_failover; QLabel *m_state, *m_trouble, *m_service, *m_cache, *m_lists; QPushButton *m_pause, *m_update; Tile m_tile[4]; DnsChart *m_chart; DnsBars *m_bars; dnsui::Table *m_log, *m_res; QButtonGroup *m_span; int m_hours = 24, m_ticks = 0; double m_newest = 0; bool m_asking = false; QJsonArray m_rows;
};
class DnsResolvers : public DnsTab {
    Q_OBJECT
public:
    explicit DnsResolvers(Engine *e); void refresh() override; void edit(const QJsonObject &u); void catalog();
private:
    bool anyOn() const; void move(int by); void bench(); void exportFile(); void importFile(); QButtonGroup *m_mode; dnsui::Table *m_table; QComboBox *m_strategy; QLabel *m_hint, *m_strategyText; QCheckBox *m_mix, *m_fallback, *m_encrypted; QPushButton *m_buttons[8]; QHash<QString, QJsonObject> m_bench; bool m_testing = false;
};
class DnsLists : public DnsTab {
    Q_OBJECT
public:
    DnsLists(Engine *e, bool allow); void refresh() override; void edit(const QJsonObject &old, const QString &text = {}, bool big = false);
private:
    void change(); bool m_allow; QComboBox *m_profile, *m_every; QLabel *m_sum; dnsui::Table *m_table; QPushButton *m_update, *m_remove, *m_edit; QJsonArray m_rows; bool m_asking = false;
};
class RuleEdit; struct RuleColors;
class DnsOwn : public DnsTab { // eigene Regeln als Text, eine je Zeile
    Q_OBJECT
public:
    explicit DnsOwn(Engine *e); void refresh() override;
private:
    void buttons(); void check(); void save(); RuleEdit *m_text; RuleColors *m_colors; QLabel *m_state, *m_bad; QPushButton *m_save, *m_undo; QVBoxLayout *m_times; QString m_base; QJsonArray m_due; QTimer m_wait; int m_rules = 0; bool m_filled = false, m_saving = false;
};
class DnsHistory : public DnsTab {
    Q_OBJECT
public:
    explicit DnsHistory(Engine *e); void refresh() override { if (!m_page) load(); } void only(const QString &app);
protected:
    void showEvent(QShowEvent *) override { load(); }
private:
    void load(); void save(); QLineEdit *m_find; QComboBox *m_result, *m_cat, *m_since; dnsui::Table *m_table; QLabel *m_count; QPushButton *m_prev, *m_next; QJsonArray m_rows; QTimer m_typing; int m_page = 0; bool m_asking = false; QString m_app;
};
class DnsApps : public DnsTab {
    Q_OBJECT
public:
    explicit DnsApps(Engine *e); void refresh() override;
signals:
    void historyWanted(const QString &app);
private:
    dnsui::Table *m_table, *m_top[2]; QLabel *m_note, *m_sum; bool m_asking = false; QHash<QString, QString> m_paths;
};
class DnsRewrites : public DnsTab {
    Q_OBJECT
public:
    explicit DnsRewrites(Engine *e); void refresh() override; void edit(const QJsonObject &r);
private:
    dnsui::Table *m_table; QPushButton *m_edit, *m_remove; bool m_filling = false;
};
class DnsCacheTab : public DnsTab {
    Q_OBJECT
public:
    explicit DnsCacheTab(Engine *e); void refresh() override;
private:
    QLineEdit *m_find; dnsui::Table *m_table; QLabel *m_sum; QPushButton *m_drop; bool m_asking = false;
};
class DnsSettings : public DnsTab {
    Q_OBJECT
public:
    explicit DnsSettings(Engine *e); void refresh() override;
    void exportTo(const QString &dir); void importFrom(const QString &file); // adblock.json, ohne Dateiauswahl
private:
    void exportFile(); void importFile(); void fillAdapters(const QJsonArray &a); QCheckBox *box(QVBoxLayout *to, const QString &t, const char *key, const QString &hint = {}); QComboBox *choice(QVBoxLayout *to, const QString &t, const char *key, const QList<QPair<QString, QVariant>> &v);
    void number(QVBoxLayout *to, const QString &t, const char *key, int low, int high, const QString &zero, const QString &hint); QLineEdit *address(QBoxLayout *to, const QString &t, const char *key, const QString &example); bool eventFilter(QObject *o, QEvent *e) override;
    QHash<QString, QSpinBox *> m_numbers; QHash<QString, QLineEdit *> m_texts; QLabel *m_mode, *m_limit; QWidget *m_custom; QHash<QString, QCheckBox *> m_boxes; QHash<QString, QComboBox *> m_choices; QCheckBox *m_auto, *m_allAdapters, *m_widget; QVBoxLayout *m_adapters, *m_lan; QLineEdit *m_zones; void sendApi(bool on, bool lan, const QString &done); QCheckBox *m_api, *m_apiLan, *m_apiClient; QLineEdit *m_apiUser, *m_apiPass; QSpinBox *m_apiPort; QLabel *m_apiHelp, *m_apiInfo; QComboBox *m_apiTokens; QPushButton *m_tokenRevoke; QLabel *m_info; QJsonArray m_have; bool m_filling = false, m_asking = false; QList<QPushButton *> m_service;
};
/** Erstes Einschalten: was passiert, welcher Resolver, welche Filter. */
class DnsSetup : public QDialog {
    Q_OBJECT
public:
    DnsSetup(Engine *e, QWidget *parent);
signals:
    void message(const QString &text, bool error);
private:
    void go(); Engine *m_e; QComboBox *m_resolver, *m_profile; QCheckBox *m_auto; QPushButton *m_yes, *m_no; QLabel *m_state; bool m_running = false;
protected:
    void reject() override { if (!m_running) QDialog::reject(); }
};
class DnsPage : public QWidget {
    Q_OBJECT
public:
    explicit DnsPage(Engine *e); void showTab(int i); int current() const; void refreshTab(); void turn(bool on); void pause(int minutes); void profile(const QString &p); void restart(); static QString stateText(const DnsLink &l);
signals:
    void message(const QString &text, bool error); void firewallWanted(const QString &path); void trafficWanted(const QString &name); void adaptersWanted(); void widgetWanted(bool on);
protected:
    void showEvent(QShowEvent *) override { m_e->dns.watch(this, true); } void hideEvent(QHideEvent *) override { m_e->dns.watch(this, false); } void resizeEvent(QResizeEvent *) override { arrows(); }
private:
    void arrows(); Engine *m_e; QScrollArea *m_bar; QPushButton *m_left, *m_right; QStackedWidget *m_tabs; QButtonGroup *m_group; QPointer<DnsSetup> m_setup;
};
