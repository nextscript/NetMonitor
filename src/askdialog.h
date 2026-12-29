#pragma once
#include <QDialog>
#include <QTextEdit>

class QGridLayout; class QHBoxLayout; class QPushButton; class QScrollArea; class QVBoxLayout;

/** Klartext, der überall umbrechen darf und genau so hoch ist, wie er es bei seiner Breite sein muss. Beim Kopieren kommen keine Umbrüche dazu. */
class WrapText : public QTextEdit {
public:
    explicit WrapText(const QString &text, const char *name = "");
    int heightForWidth(int w) const override;
    bool hasHeightForWidth() const override { return true; }
    QSize sizeHint() const override; QSize minimumSizeHint() const override;
protected:
    void changeEvent(QEvent *e) override; void contextMenuEvent(QContextMenuEvent *e) override; void wheelEvent(QWheelEvent *e) override; QMimeData *createMimeDataFromSelection() const override;
private:
    QString m_text; mutable int m_w = -1, m_h = 0; // Höhe nur bei neuer Breite oder Schrift neu messen
};

/** Nachfrage der Firewall. Erst steht die Breite fest, dann wird die Höhe gemessen; nur die Angaben scrollen, und nur, wenn der Bildschirm nicht reicht. */
class AskDialog : public QDialog {
public:
    AskDialog(const QPixmap &icon, const QString &head, const QString &note);
    void row(const QString &key, const QString &value); // leere Werte bekommen keine Zeile
    void add(QPushButton *b, bool right = false);
    void place(const QRect &available); // unten rechts, immer ganz auf dem Bildschirm
protected:
    bool event(QEvent *e) override;
private:
    void fit(); void later();
    QVBoxLayout *m_l; QHBoxLayout *m_head, *m_buttons; WrapText *m_title, *m_note; QScrollArea *m_area; QWidget *m_box; QGridLayout *m_grid; QRect m_avail; bool m_waiting = false; int m_rows = 0;
};
