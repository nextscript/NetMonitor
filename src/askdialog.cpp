#include "askdialog.h"
#include <QtWidgets>

WrapText::WrapText(const QString &text, const char *name) : m_text(text)
{
    setObjectName(name); setReadOnly(true); setAcceptRichText(false); setUndoRedoEnabled(false); setFrameShape(QFrame::NoFrame); setFocusPolicy(Qt::ClickFocus); setTabChangesFocus(true); setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere); document()->setDocumentMargin(0); setStyleSheet("background: transparent; border: 0; selection-background-color: #2b6b5e;"); setPlainText(text); setToolTip("<p style='white-space:pre-wrap'>" + text.toHtmlEscaped() + "</p>");
    QSizePolicy p(QSizePolicy::Expanding, QSizePolicy::Preferred); p.setHeightForWidth(true); setSizePolicy(p);
}
int WrapText::heightForWidth(int w) const
{
    if (w == m_w) return m_h;
    ensurePolished(); QTextDocument d; d.setDocumentMargin(0); d.setDefaultFont(font()); QTextOption o; o.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere); d.setDefaultTextOption(o); d.setPlainText(m_text); d.setTextWidth(std::max(w, 1)); m_w = w; return m_h = int(std::ceil(d.size().height()));
}
QSize WrapText::sizeHint() const { return {200, heightForWidth(std::max(width(), 1))}; }
QSize WrapText::minimumSizeHint() const { ensurePolished(); return {40, fontMetrics().height()}; }
void WrapText::changeEvent(QEvent *e) { QTextEdit::changeEvent(e); if (e->type() == QEvent::FontChange || e->type() == QEvent::StyleChange) { m_w = -1; updateGeometry(); } }
void WrapText::wheelEvent(QWheelEvent *e) { e->ignore(); } // rollt den Bereich darum herum
QMimeData *WrapText::createMimeDataFromSelection() const { auto *m = new QMimeData; m->setText(textCursor().selectedText().replace(QChar::ParagraphSeparator, '\n').replace(QChar::LineSeparator, '\n')); return m; }
void WrapText::contextMenuEvent(QContextMenuEvent *e)
{
    QMenu m; auto *c = m.addAction(QObject::tr("Kopieren"), this, &QTextEdit::copy); c->setEnabled(textCursor().hasSelection()); m.addAction(QObject::tr("Vollständigen Wert kopieren"), this, [this] { QGuiApplication::clipboard()->setText(m_text); }); m.exec(e->globalPos());
}

AskDialog::AskDialog(const QPixmap &icon, const QString &head, const QString &note) : QDialog(nullptr, Qt::Tool | Qt::WindowStaysOnTopHint | Qt::CustomizeWindowHint | Qt::WindowTitleHint | Qt::WindowCloseButtonHint)
{
    m_l = new QVBoxLayout(this); m_l->setContentsMargins(20, 18, 20, 18); m_l->setSpacing(12); m_head = new QHBoxLayout; m_head->setSpacing(14); auto *ic = new QLabel; ic->setPixmap(icon); m_head->addWidget(ic, 0, Qt::AlignTop); m_head->addWidget(m_title = new WrapText(head, "big"), 1, Qt::AlignVCenter); m_l->addLayout(m_head);
    m_area = new QScrollArea; m_area->setFrameShape(QFrame::NoFrame); m_area->setWidgetResizable(true); m_area->setFocusPolicy(Qt::NoFocus); m_area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); m_box = new QWidget; m_box->setObjectName("askBox"); m_area->setStyleSheet("QScrollArea, #askBox { background: transparent; }"); m_grid = new QGridLayout(m_box); m_grid->setContentsMargins(0, 0, 0, 0); m_grid->setHorizontalSpacing(14); m_grid->setVerticalSpacing(8); m_grid->setColumnStretch(1, 1); m_area->setWidget(m_box); m_l->addWidget(m_area);
    m_l->addWidget(m_note = new WrapText(note, "mute")); m_buttons = new QHBoxLayout; m_buttons->addStretch(); m_l->addLayout(m_buttons);
}
void AskDialog::row(const QString &key, const QString &value)
{
    if (value.isEmpty()) return;
    auto *k = new QLabel(key); k->setObjectName("mute"); k->setTextFormat(Qt::PlainText); m_grid->addWidget(k, m_rows, 0, Qt::AlignTop | Qt::AlignLeft); m_grid->addWidget(new WrapText(value), m_rows++, 1);
}
void AskDialog::add(QPushButton *b, bool right) { if (right) m_buttons->addWidget(b); else m_buttons->insertWidget(m_buttons->count() - 1, b); }
void AskDialog::fit()
{
    if (m_avail.isEmpty()) return;
    const QSize frame = isVisible() ? frameGeometry().size() - size() : QSize(16, 40); const QMargins m = m_l->contentsMargins(); const int side = m.left() + m.right();
    const int w = std::min(std::max(500, m_buttons->sizeHint().width() + side), m_avail.width() - frame.width()), in = w - side, tw = in - m_head->itemAt(0)->sizeHint().width() - m_head->spacing();
    const auto fix = [](QWidget *x, int h) { if (x->minimumHeight() != h || x->maximumHeight() != h) x->setFixedHeight(h); };
    fix(m_title, m_title->heightForWidth(tw)); fix(m_note, m_note->heightForWidth(in)); const int need = m_rows ? m_grid->heightForWidth(in) : 0, rest = m.top() + m.bottom() + std::max(m_title->height(), m_head->itemAt(0)->sizeHint().height()) + m_note->height() + m_buttons->sizeHint().height() + 3 * m_l->spacing(), room = m_avail.height() - frame.height() - rest;
    const bool roll = need > room; const int area = std::max(roll ? room : need, 40); m_area->setVerticalScrollBarPolicy(roll ? Qt::ScrollBarAlwaysOn : Qt::ScrollBarAlwaysOff); fix(m_area, area); const QSize z(w, rest + area); if (z != size() || minimumSize() != z) setFixedSize(z);
    // Ecke unten rechts bleibt, wo sie ist; danach ganz auf den Bildschirm
    const QSize all = z + frame; QPoint p = isVisible() ? QPoint(frameGeometry().right() + 1 - all.width(), frameGeometry().bottom() + 1 - all.height()) : QPoint(m_avail.right() - w - 24, m_avail.bottom() - z.height() - 56); p.setX(std::max(m_avail.left(), std::min(p.x(), m_avail.right() + 1 - all.width()))); p.setY(std::max(m_avail.top(), std::min(p.y(), m_avail.bottom() + 1 - all.height()))); if (p != pos()) move(p);
}
void AskDialog::place(const QRect &available) { m_avail = available; for (auto *x : findChildren<QWidget *>()) x->ensurePolished(); m_grid->invalidate(); m_buttons->invalidate(); fit(); }
void AskDialog::later() { if (m_waiting) return; m_waiting = true; QTimer::singleShot(0, this, [this] { m_waiting = false; if (auto *s = screen(); s && isVisible() && !m_avail.isEmpty() && s->availableGeometry().contains(frameGeometry().center())) m_avail = s->availableGeometry(); m_grid->invalidate(); m_buttons->invalidate(); fit(); }); }
bool AskDialog::event(QEvent *e)
{
    const bool r = QDialog::event(e); switch (e->type()) { case QEvent::Show: case QEvent::FontChange: case QEvent::StyleChange: case QEvent::ScreenChangeInternal: case QEvent::DevicePixelRatioChange: later(); break; default: break; } return r; // einmal nachmessen, dann ist Ruhe
}
