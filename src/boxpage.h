#pragma once
#include "engine.h"
#include <QWidget>
class BoxFlow; class QLabel; class QPushButton; class QStackedWidget; class QTableWidget;

/** Reiter „FritzBOX“ der Leitungsseite: Router, Durchsatz des ganzen Anschlusses und öffentliche IP-Adresse. */
class WanPage : public QWidget {
    Q_OBJECT
public:
    explicit WanPage(Engine *e);
protected:
    void showEvent(QShowEvent *) override; void hideEvent(QHideEvent *) override;
private:
    void fill(); void fillLive(); void login(); void details(bool on); void live();
    Engine *m_e; BoxFlow *m_flow; QLabel *m_name, *m_state, *m_more, *m_error, *m_source, *m_tile[4], *m_tileSub[4], *m_dot[8], *m_check[8]; QPushButton *m_login, *m_detail; QStackedWidget *m_low; QTableWidget *m_log, *m_calls;
};
