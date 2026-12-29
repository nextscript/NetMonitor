#pragma once
#include "engine.h"
#include <QAbstractTableModel>
#include <QColor>
#include <QIcon>
#include <QSortFilterProxyModel>
#include <QStyledItemDelegate>

namespace ui {
inline const QColor Bg{"#0a1015"}, Panel{"#101920"}, Raise{"#182530"}, Line{"#20303c"}, Text{"#e6eef2"}, Mute{"#8ba0ad"}, Down{"#54e0c0"}, Up{"#ffb163"}, Ext{"#ff6190"};
QColor procColor(const QString &label);
QString size(double bytes);
QFont fitted(QFont f, const QString &text, double width); // verkleinert die Schrift, bis der Text passt
QString rate(double bytes); // leer bei 0
QIcon icon(const QString &path);
QPixmap badge(const QString &label, const QString &path, int px, qreal dpr);
}
enum { SortRole = Qt::UserRole + 1, FlowIdRole, LabelRole };

class FlowModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Col { Proc, Dir, Host, Service, Place, Org, Rd, Ru, Sum, ColCount };
    explicit FlowModel(Engine *e, QObject *p) : QAbstractTableModel(p), m_e(e) {}
    void refresh();
    FlowPtr at(int row) const { return row >= 0 && row < int(m_rows.size()) ? m_rows[size_t(row)] : nullptr; }
    FlowPtr byId(quint64 id) const;
    int rowCount(const QModelIndex &p = {}) const override { return p.isValid() ? 0 : int(m_rows.size()); }
    int columnCount(const QModelIndex & = {}) const override { return ColCount; }
    QVariant data(const QModelIndex &i, int role) const override;
    QVariant headerData(int s, Qt::Orientation o, int role) const override;
private:
    Engine *m_e; std::vector<FlowPtr> m_rows;
};

struct Filter { QString proc, text; int quick = 0; bool ok(const Flow &f) const; }; // 0 alle, 1 Internet, 2 Heimnetz, 3 von außen, 4 aktiv
class FlowFilter : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    Filter filter; void update() { invalidate(); }
protected:
    bool filterAcceptsRow(int r, const QModelIndex &) const override { return filter.ok(*static_cast<FlowModel *>(sourceModel())->at(r)); }
};

class PacketModel : public QAbstractTableModel {
    Q_OBJECT
public:
    using QAbstractTableModel::QAbstractTableModel;
    void add(const std::vector<PacketRow> &rows, const Filter &f);
    void setFilter(const Filter &f);
    FlowPtr flow(int row) const { return row >= 0 && row < int(m_shown.size()) ? m_shown[size_t(row)].flow : nullptr; }
    int rowCount(const QModelIndex &p = {}) const override { return p.isValid() ? 0 : int(m_shown.size()); }
    int columnCount(const QModelIndex & = {}) const override { return 7; }
    QVariant data(const QModelIndex &i, int role) const override;
    QVariant headerData(int s, Qt::Orientation o, int role) const override;
private:
    std::deque<PacketRow> m_all, m_shown;
};

struct ProcRow { QString label, path; double d = 0, u = 0; quint64 sum = 0; int open = 0; int state = 0; }; // state: 1 pausiert, 2 gesperrt
class ProcModel : public QAbstractListModel {
    Q_OBJECT
public:
    explicit ProcModel(Engine *e, QObject *p) : QAbstractListModel(p), m_e(e) {}
    void refresh();
    const ProcRow *at(int r) const { return r >= 0 && r < int(m_rows.size()) ? &m_rows[size_t(r)] : nullptr; }
    int rowCount(const QModelIndex &p = {}) const override { return p.isValid() ? 0 : int(m_rows.size()); }
    QVariant data(const QModelIndex &i, int role) const override;
private:
    Engine *m_e; std::vector<ProcRow> m_rows;
};
class ProcDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    QString active;
    void paint(QPainter *p, const QStyleOptionViewItem &o, const QModelIndex &i) const override;
    QSize sizeHint(const QStyleOptionViewItem &, const QModelIndex &) const override { return {200, 48}; }
};
