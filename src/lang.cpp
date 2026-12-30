#include "lang.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QPointer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QRegularExpression>
#include <algorithm>

namespace lang {
QString folder()
{
    const QString d = QCoreApplication::applicationDirPath() + "/lang"; return QDir(d).exists() ? d : QCoreApplication::applicationDirPath() + "/../lang"; // beim Entwickeln liegt die EXE in build
}
bool fits(const QString &a, const QString &b)
{
    static const QRegularExpression re("%L?[1-9]"); const auto all = [](const QString &s) { QStringList l; for (auto i = re.globalMatch(s); i.hasNext();) l << i.next().captured().remove('L'); l.sort(); l.removeDuplicates(); return l; };
    return !b.trimmed().isEmpty() && all(a) == all(b);
}
bool read(const QString &file, QString *name, QString *locale, Texts *texts)
{
    QFile f(file); if (f.size() > 4 << 20 || !f.open(QIODevice::ReadOnly)) return false;
    QByteArray b = f.readAll(); if (b.startsWith("\xEF\xBB\xBF")) b.remove(0, 3); // der Windows-Editor schreibt gern ein BOM
    const auto o = QJsonDocument::fromJson(b).object(); const auto t = o.value("texts").toObject(); if (t.isEmpty()) return false;
    const QString id = QFileInfo(file).completeBaseName(); if (name) *name = o.value("name").toString(id); if (locale) *locale = o.value("locale").toString(id);
    if (texts) for (auto i = t.begin(); i != t.end(); ++i) if (const QString s = i.value().toString(); fits(i.key(), s)) texts->insert(i.key(), s);
    return true;
}
std::vector<Pack> packs(const QString &dir)
{
    std::vector<Pack> r; for (const auto &f : QDir(dir).entryInfoList({"*.json"}, QDir::Files)) { Pack p{f.completeBaseName(), {}}; if (p.id.compare("de", Qt::CaseInsensitive) && read(f.filePath(), &p.name, nullptr, nullptr)) r.push_back(p); }
    std::sort(r.begin(), r.end(), [](auto &a, auto &b) { return a.name.localeAwareCompare(b.name) < 0; }); r.insert(r.begin(), {"de", "Deutsch"}); return r;
}
QString choose(const QString &wanted, const QString &dir, const QStringList &system)
{
    const auto l = packs(dir); const auto has = [&](const QString &id) -> QString { for (const auto &p : l) if (!p.id.compare(id, Qt::CaseInsensitive)) return p.id; return {}; };
    if (const QString w = has(wanted); !w.isEmpty()) return w;
    for (QString s : system) { s.replace('_', '-'); if (const QString w = has(s); !w.isEmpty()) return w; if (const QString w = has(s.section('-', 0, 0)); !w.isEmpty()) return w; }
    const QString en = has("en"); return en.isEmpty() ? "de" : en;
}
void install(const QString &wanted, const QString &dir)
{
    const QString id = choose(wanted, dir, QLocale::system().uiLanguages()); static QPointer<QTranslator> before; delete before; auto *t = new PackTranslator(qApp); before = t; /* sonst schiene die vorige Sprache durch */ QString loc = "de";
    if (id == "de") t->texts = {{"&Yes", "&Ja"}, {"Cancel", "Abbrechen"}, {"Discard", "Verwerfen"}}; // Knöpfe, die Qt selbst beschriftet
    else { if (id != "en") read(dir + "/en.json", nullptr, nullptr, &t->texts); read(dir + "/" + id + ".json", nullptr, &loc, &t->texts); } // fehlende Texte erscheinen auf Englisch
    if (const QLocale sys = QLocale::system(), l(loc); l.language() != QLocale::C) QLocale::setDefault(l.language() == sys.language() ? sys : l);
    QCoreApplication::installTranslator(t);
}
}
