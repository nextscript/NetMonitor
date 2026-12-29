#pragma once
#include "engine.h"
#include <QWidget>
class QCheckBox; class QComboBox; class QLabel; class QLineEdit; class QListWidget; class QTableWidget;

/** Länder und Netzbetreiber sperren, mit Ausnahmen. */
class GeoPage : public QWidget {
    Q_OBJECT
public:
    explicit GeoPage(Engine *e); ~GeoPage() override { if (m_reader) m_reader->wait(); }
protected:
    void showEvent(QShowEvent *) override;
private:
    void fill(); void fillLog(); void countries(); void search(); void change(std::function<void(fence::Settings &)> f); QString picked(int column) const;
    Engine *m_e; bool m_filling = false; QCheckBox *m_on; QComboBox *m_mode; QLabel *m_state; QLineEdit *m_findCountry, *m_findOp; QListWidget *m_countries, *m_found, *m_ops, *m_programs, *m_addresses; QTableWidget *m_log; std::vector<std::pair<quint32, QString>> m_all; std::unique_ptr<QThread> m_reader;
};
/** Wer spricht regelmäßig mit wem? */
class PrivacyPage : public QWidget {
    Q_OBJECT
public:
    explicit PrivacyPage(Engine *e); static QString purpose(const QString &service); // Werbung, Statistik … oder leer
signals:
    void message(const QString &text, bool error);
protected:
    void showEvent(QShowEvent *) override { load(); }
private:
    void load(); void fill(); void menu(const QPoint &p);
    Engine *m_e; std::vector<History::Contact> m_v; QComboBox *m_range, *m_program; QLineEdit *m_find; QCheckBox *m_regular, *m_ads; QLabel *m_tiles[4]{}, *m_none; QTableWidget *m_table;
};
