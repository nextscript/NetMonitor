#pragma once
#include "engine.h"
#include <QWidget>
class MeshView; class QStackedWidget; class QCheckBox; class QLabel; class QLineEdit; class QPushButton; class QTableWidget;

/** Geräte an einem Adapter, als Netzbild oder Liste. Öffnet sich über die Adapterseite. */
class HomePage : public QWidget {
    Q_OBJECT
public:
    explicit HomePage(Engine *e); void open(int adapter, const QString &name);
signals:
    void back();
protected:
    void showEvent(QShowEvent *) override; void hideEvent(QHideEvent *) override;
private:
    void fill(); void edit(); void menu(const QPoint &at); void remove(); QString current() const;
    Engine *m_e; int m_adapter = 0; QTableWidget *m_table; MeshView *m_mesh; QStackedWidget *m_views; QLabel *m_title, *m_count; QPushButton *m_search, *m_edit, *m_drop; QLineEdit *m_find; QLabel *m_hint; QCheckBox *m_away; qint64 m_searched = 0;
};
/** Router und öffentliche IP-Adresse, ein Reiter der Leitungsseite. */
class WanPage : public QWidget {
    Q_OBJECT
public:
    explicit WanPage(Engine *e);
protected:
    void showEvent(QShowEvent *) override { fill(); }
private:
    void fill(); void login(); Engine *m_e; QLabel *m_router, *m_routerMore, *m_ip, *m_ipMore; QPushButton *m_login; QTableWidget *m_log;
};
