#pragma once
#include "engine.h"
#include <QAbstractButton>
#include <QButtonGroup>
#include <QComboBox>
#include <QHeaderView>
#include <QSplitter>

/** Merkt sich, was in einer Ansicht eingestellt wurde (Filter, Zeitraum, Spalten). Am Ende eines Konstruktors aufrufen: stellt erst den gespeicherten Stand her, als hätte ihn jemand angeklickt, und sichert danach jede Änderung.
    Nicht gemerkt werden Suchtexte, Anhalten und die Auswahl einzelner Programme, denn sie gelten nur für den Moment. */
namespace keep {
inline QJsonValue get(Engine *e, const QString &key) { return e->cfg.view.value(key); }
inline void put(Engine *e, const QString &key, const QJsonValue &v) { if (e->cfg.view.value(key) != v) { e->cfg.view[key] = v; e->saveSoon(); } }
inline void check(Engine *e, const QString &key, QAbstractButton *b) { if (const auto v = get(e, key); v.isBool()) b->setChecked(v.toBool()); QObject::connect(b, &QAbstractButton::toggled, b, [=](bool on) { put(e, key, on); }); }
inline void combo(Engine *e, const QString &key, QComboBox *c) // gemerkt wird der Wert, nicht der übersetzte Text
{
    const auto value = [c](int i) { const QVariant d = c->itemData(i); return d.isValid() ? QJsonValue::fromVariant(d) : QJsonValue(i); };
    if (const auto v = get(e, key); !v.isUndefined()) for (int i = 0; i < c->count(); ++i) if (value(i) == v && i != c->currentIndex()) { c->setCurrentIndex(i); emit c->activated(i); break; }
    QObject::connect(c, &QComboBox::activated, c, [=](int i) { put(e, key, value(i)); });
}
inline void group(Engine *e, const QString &key, QButtonGroup *g) { if (const auto v = get(e, key); v.isDouble()) if (auto *b = g->button(v.toInt()); b && !b->isChecked()) b->click(); QObject::connect(g, &QButtonGroup::idClicked, g, [=](int i) { put(e, key, i); }); }
inline void columns(Engine *e, const QString &name, QHeaderView *h) // Breite und Sortierung; mit anderer Spaltenzahl gilt der alte Stand nicht mehr
{
    const QString key = name + '/' + QString::number(h->count()); if (const auto v = get(e, key); v.isString()) h->restoreState(QByteArray::fromBase64(v.toString().toLatin1()));
    const auto keep = [=] { put(e, key, QString::fromLatin1(h->saveState().toBase64())); }; QObject::connect(h, &QHeaderView::sectionResized, h, keep); QObject::connect(h, &QHeaderView::sortIndicatorChanged, h, keep);
}
inline void split(Engine *e, const QString &key, QSplitter *s) { if (const auto v = get(e, key); v.isString()) s->restoreState(QByteArray::fromBase64(v.toString().toLatin1())); QObject::connect(s, &QSplitter::splitterMoved, s, [=] { put(e, key, QString::fromLatin1(s->saveState().toBase64())); }); }
}
