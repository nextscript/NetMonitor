#include "models.h"
#include <QDateTime>
#include <QDir>
#include <QFileIconProvider>
#include <QFontMetrics>
#include <QLocale>
#include <QPainter>

namespace ui {
QColor procColor(const QString &s)
{
    static const QColor c[] = {"#7cc4ff", "#c4a5ff", "#f5d76e", "#8fe388", "#ff9d8a", "#6fe0e8", "#f2a6dc", "#b6c97a", "#9fb4ff", "#e8b98a"};
    quint32 h = 7; for (QChar x : s) h = h * 31 + x.unicode(); return c[h % 10];
}
QFont fitted(QFont f, const QString &text, double width) { while (f.pixelSize() > 8 && QFontMetrics(f).horizontalAdvance(text) > width) f.setPixelSize(f.pixelSize() - 1); return f; }
QString size(double b)
{
    static const char *u[] = {"B", "KB", "MB", "GB", "TB"}; int i = 0; while (b >= 1000 && i < 4) { b /= 1000; ++i; }
    return QLocale().toString(b, 'f', i && b < 100 ? 1 : 0) + ' ' + u[i];
}
QString rate(double b) { return b < 1 ? QString() : size(b) + "/s"; }
QIcon icon(const QString &path)
{
    static QHash<QString, QIcon> cache; if (path.isEmpty()) return {};
    auto it = cache.find(path); if (it == cache.end()) it = cache.insert(path, QFileIconProvider().icon(QFileInfo(path))); return *it;
}
QPixmap badge(const QString &label, const QString &path, int px, qreal dpr)
{
    static QHash<QString, QPixmap> cache; const QString k = QStringLiteral("%1|%2|%3|%4").arg(label, path).arg(px).arg(dpr); if (auto it = cache.find(k); it != cache.end()) return *it;
    QPixmap m; if (const QIcon i = icon(path); !i.isNull()) m = i.pixmap(QSize(px, px), dpr);
    if (m.isNull()) {
        m = QPixmap(QSize(px, px) * dpr); m.setDevicePixelRatio(dpr); m.fill(Qt::transparent); QPainter p(&m); p.setRenderHint(QPainter::Antialiasing); p.setBrush(procColor(label)); p.setPen(Qt::NoPen); p.drawRoundedRect(0, 0, px, px, px * .25, px * .25);
        QFont f = p.font(); f.setPixelSize(px * 6 / 10); f.setBold(true); p.setFont(f); p.setPen(Bg); p.drawText(QRect(0, 0, px, px), Qt::AlignCenter, label.left(1).toUpper());
    }
    return cache[k] = m;
}
}

void FlowModel::refresh()
{
    const auto &all = m_e->table().flows(); QSet<quint64> have;
    for (int i = int(m_rows.size()) - 1; i >= 0; --i) {
        const auto it = all.constFind(m_rows[size_t(i)]->key);
        if (it == all.constEnd() || (*it)->id != m_rows[size_t(i)]->id) { beginRemoveRows({}, i, i); m_rows.erase(m_rows.begin() + i); endRemoveRows(); } else have.insert(m_rows[size_t(i)]->id);
    }
    if (!m_rows.empty()) emit dataChanged(index(0, 0), index(int(m_rows.size()) - 1, ColCount - 1));
    std::vector<FlowPtr> add; for (const auto &f : all) if (!have.contains(f->id)) add.push_back(f);
    if (!add.empty()) { beginInsertRows({}, int(m_rows.size()), int(m_rows.size() + add.size()) - 1); m_rows.insert(m_rows.end(), add.begin(), add.end()); endInsertRows(); }
}
FlowPtr FlowModel::byId(quint64 id) const { for (const auto &f : m_rows) if (f->id == id) return f; return nullptr; }

QVariant FlowModel::data(const QModelIndex &i, int role) const
{
    const FlowPtr f = at(i.row()); if (!f) return {};
    const int c = i.column();
    if (role == FlowIdRole) return f->id;
    if (role == SortRole) switch (c) { case Rd: return f->rd; case Ru: return f->ru; case Sum: return f->sum(); default: return data(i, Qt::DisplayRole).toString().toLower(); }
    if (role == Qt::DisplayRole) switch (c) {
        case Proc: return f->hasPid ? QStringLiteral("%1 (%2)").arg(f->label()).arg(f->proc.pid) : f->label();
        case Dir: return f->origin == Origin::In ? tr("Von außen") : tr("Vom PC");
        case Host: return f->via.isEmpty() ? f->hostLabel() : tr("%1 über %2").arg(f->hostLabel(), f->via);
        case Service: return f->service(); case Place: return f->place(); case Org: return f->geo.org;
        case Rd: return ui::rate(f->rd); case Ru: return ui::rate(f->ru); case Sum: return ui::size(double(f->sum()));
    }
    if (role == Qt::DecorationRole && c == Proc) return ui::badge(f->label(), f->proc.path, 18, 1);
    if (role == Qt::TextAlignmentRole && c >= Rd) return int(Qt::AlignRight | Qt::AlignVCenter);
    if (role == Qt::ToolTipRole) return tr("%1\n%2 Port %3").arg(f->hostLabel(), f->key.rip.str()).arg(f->key.rport);
    if (role == Qt::ForegroundRole) {
        if (m_e->ruleOn(*f)) return ui::Up;
        if (f->closed) return QColor("#5b6f7b");
        if (c == Dir && f->external()) return ui::Ext; if (c == Rd) return ui::Down; if (c == Ru) return ui::Up;
        if (c == Place || c == Org || c == Service) return ui::Mute;
    }
    return {};
}
QVariant FlowModel::headerData(int s, Qt::Orientation o, int role) const
{
    static const char *n[] = {QT_TR_NOOP("Prozess"), QT_TR_NOOP("Aufbau"), QT_TR_NOOP("Gegenstelle"), QT_TR_NOOP("Dienst"), QT_TR_NOOP("Ort"), QT_TR_NOOP("Betreiber"), QT_TR_NOOP("Rein"), QT_TR_NOOP("Raus"), QT_TR_NOOP("Gesamt")};
    if (o == Qt::Horizontal && role == Qt::DisplayRole) return tr(n[s]);
    if (role == Qt::TextAlignmentRole) return int((s >= Rd ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter); return {};
}
bool Filter::ok(const Flow &f) const
{
    if (!proc.isEmpty() && f.label() != proc) return false;
    if ((quick == 1 && f.scope != Scope::Internet) || (quick == 2 && f.scope == Scope::Internet) || (quick == 3 && !f.external()) || (quick == 4 && f.rd + f.ru < 1)) return false;
    if (text.isEmpty()) return true;
    for (const QString &s : {f.label(), f.host, f.key.rip.str(), QString::number(f.key.rport), QString::number(f.key.lport), f.service(), f.place(), f.geo.org, QString::number(f.proc.pid), f.via}) if (s.contains(text, Qt::CaseInsensitive)) return true;
    return false;
}

void PacketModel::add(const std::vector<PacketRow> &rows, const Filter &f)
{
    std::vector<PacketRow> ok; for (const auto &r : rows) { m_all.push_front(r); if (f.ok(*r.flow)) ok.push_back(r); }
    while (m_all.size() > 3000) m_all.pop_back();
    if (ok.empty()) return;
    beginInsertRows({}, 0, int(ok.size()) - 1); for (const auto &r : ok) m_shown.push_front(r); endInsertRows();
    if (m_shown.size() > 1000) { beginRemoveRows({}, 1000, int(m_shown.size()) - 1); m_shown.resize(1000, m_shown.front()); endRemoveRows(); }
}
void PacketModel::setFilter(const Filter &f) { beginResetModel(); m_shown.clear(); for (const auto &r : m_all) if (m_shown.size() < 1000 && f.ok(*r.flow)) m_shown.push_back(r); endResetModel(); }
QVariant PacketModel::data(const QModelIndex &i, int role) const
{
    if (i.row() >= int(m_shown.size())) return {}; const PacketRow &r = m_shown[size_t(i.row())];
    if (role == Qt::DisplayRole) switch (i.column()) {
        case 0: return QDateTime::fromMSecsSinceEpoch(r.ts).toString("HH:mm:ss.zzz"); case 1: return r.out ? tr("raus ↑") : tr("rein ↓"); case 2: return r.flow->label(); case 3: return r.flow->hostLabel(); case 4: return r.flow->service();
        case 5: return ui::size(r.len); case 6: return r.info.isEmpty() ? flagText(r.flags) : r.info; }
    if (role == Qt::ForegroundRole) return i.column() == 1 ? (r.out ? ui::Up : ui::Down) : i.column() == 6 ? ui::Mute : ui::Text;
    if (role == Qt::TextAlignmentRole && i.column() == 5) return int(Qt::AlignRight | Qt::AlignVCenter); return {};
}
QVariant PacketModel::headerData(int s, Qt::Orientation o, int role) const
{
    static const char *n[] = {QT_TR_NOOP("Zeit"), QT_TR_NOOP("Richtung"), QT_TR_NOOP("Prozess"), QT_TR_NOOP("Gegenstelle"), QT_TR_NOOP("Dienst"), QT_TR_NOOP("Größe"), QT_TR_NOOP("Inhalt")};
    if (o == Qt::Horizontal && role == Qt::DisplayRole) return tr(n[s]);
    if (role == Qt::TextAlignmentRole) return int((s == 5 ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter); return {};
}

void ProcModel::refresh()
{
    QHash<QString, ProcRow> m;
    for (const auto &f : m_e->table().flows()) {
        ProcRow &r = m[f->label()]; r.label = f->label(); if (r.path.isEmpty()) r.path = f->proc.path; r.d += f->rd; r.u += f->ru; r.sum += f->sum(); r.open += !f->closed;
    }
    std::vector<ProcRow> v(m.begin(), m.end());
    for (auto &r : v) if (!r.path.isEmpty()) if (const int i = m_e->ruleFor({QDir::toNativeSeparators(r.path)}); i >= 0 && m_e->cfg.rules[size_t(i)].enabled) r.state = m_e->cfg.rules[size_t(i)].pause ? 1 : 2;
    std::sort(v.begin(), v.end(), [](auto &a, auto &b) { return a.sum != b.sum ? a.sum > b.sum : a.label < b.label; });
    const int o = int(m_rows.size()), n = int(v.size());
    if (n > o) { beginInsertRows({}, o, n - 1); m_rows = std::move(v); endInsertRows(); } else if (n < o) { beginRemoveRows({}, n, o - 1); m_rows = std::move(v); endRemoveRows(); } else m_rows = std::move(v);
    if (n) emit dataChanged(index(0), index(n - 1));
}
QVariant ProcModel::data(const QModelIndex &i, int role) const { const auto *r = at(i.row()); return !r ? QVariant() : role == LabelRole || role == Qt::DisplayRole ? r->label : role == Qt::ToolTipRole ? (r->path.isEmpty() ? r->label : r->path) : QVariant(); }

void ProcDelegate::paint(QPainter *p, const QStyleOptionViewItem &o, const QModelIndex &i) const
{
    const ProcRow *r = static_cast<const ProcModel *>(i.model())->at(i.row()); if (!r) return;
    p->save(); p->setRenderHint(QPainter::Antialiasing); const QRect b = o.rect.adjusted(6, 1, -6, -1); const bool on = r->label == active;
    if (on || o.state & QStyle::State_MouseOver) { p->setBrush(on ? ui::Raise : ui::Panel); p->setPen(on ? QPen(ui::Down) : Qt::NoPen); p->drawRoundedRect(b, 8, 8); }
    if (r->state) p->setOpacity(.55);
    p->drawPixmap(b.left() + 10, b.top() + 11, ui::badge(r->label, r->path, 24, p->device()->devicePixelRatioF())); p->setOpacity(1);
    const int x = b.left() + 44, w = b.width() - 54, half = b.height() / 2; const QFontMetrics fm(o.font);
    const QString d = ui::rate(r->d), u = ui::rate(r->u); const int rw = std::max(fm.horizontalAdvance(d), fm.horizontalAdvance(u)) + 8;
    p->setFont(o.font); p->setPen(ui::Text); p->drawText(QRect(x, b.top() + 3, w - rw, half - 2), Qt::AlignVCenter, fm.elidedText(r->label, Qt::ElideRight, w - rw));
    p->setPen(r->state ? ui::Up : ui::Mute); p->drawText(QRect(x, b.top() + half - 1, w - rw, half - 2), Qt::AlignVCenter, fm.elidedText(r->state == 1 ? tr("Pausiert") : r->state == 2 ? tr("Gesperrt") : tr("%1 offen, %2").arg(r->open).arg(ui::size(double(r->sum))), Qt::ElideRight, w - rw));
    p->setPen(ui::Down); p->drawText(QRect(x, b.top() + 3, w, half - 2), Qt::AlignRight | Qt::AlignVCenter, d); p->setPen(ui::Up); p->drawText(QRect(x, b.top() + half - 1, w, half - 2), Qt::AlignRight | Qt::AlignVCenter, u);
    p->restore();
}
