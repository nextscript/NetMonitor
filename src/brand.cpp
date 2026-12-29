#include "brand.h"
#include <QHash>
#include <QPixmap>
#include <QRegularExpression>

namespace brand {
struct Entry { const char *id, *re; };
static QString pick(const QString &t, const auto &list) { if (!t.isEmpty()) for (const auto &e : list) if (t.contains(QRegularExpression(e.re, QRegularExpression::CaseInsensitiveOption))) return e.id; return {}; }
// Zulieferer wie Intel, Espressif oder Samsung Electro-Mechanics fehlen mit Absicht: Ihr Chip steckt in Geräten anderer Marken
QString maker(const QString &v)
{
    static const Entry l[] = {{"playstation", "^sony (interactive|computer) ent"}, {"philipshue", "^(philips lighting|signify)"}, {"apple", "^apple\\b"}, {"samsung", "^samsung electronics"}, {"huawei", "^huawei\\b"}, {"honor", "^honor\\b"}, {"xiaomi", "^(beijing )?xiaomi"}, {"oneplus", "^oneplus"}, {"oppo", "oppo mobile|^oppo\\b"}, {"vivo", "^vivo mobile"}, {"google", "^google\\b"}, {"motorola", "^motorola mobility"}, {"nokia", "^(nokia\\b|hmd global)"}, {"sony", "^sony\\b"}, {"lg", "^lg electronics"}, {"asus", "^asus"}, {"acer", "^acer\\b"}, {"msi", "^micro-star"}, {"hp", "^(hewlett[ -]packard|hp inc|hp\\b)"}, {"dell", "^dell\\b"}, {"lenovo", "^lenovo"}, {"raspberrypi", "^raspberry pi"}, {"sonos", "^sonos"}, {"bosch", "^(robert )?bosch\\b"}, {"siemens", "^siemens\\b"}, {"fritz", "^avm\\b"}, {"tplink", "^tp-?link"}, {"netgear", "^netgear"}, {"ubiquiti", "^ubiquiti"}, {"cisco", "^cisco"}, {"ikea", "^ikea"}, {"shelly", "^(shelly|allterco)"}, {"synology", "^synology"}, {"qnap", "^qnap"}, {"epson", "^seiko epson"}, {"panasonic", "^panasonic"}, {"roku", "^roku"}, {"tesla", "^tesla\\b"}, {"mikrotik", "^(mikrotik|routerboard)"}, {"tado", "^tado"}, {"bose", "^bose\\b"}, {"jbl", "^jbl\\b"}, {"garmin", "^garmin"}, {"fitbit", "^fitbit"}, {"razer", "^razer"}, {"ring", "^ring (llc|inc)"}, {"yale", "^yale\\b"}, {"seagate", "^seagate"}, {"supermicro", "^super ?micro"}}; return pick(v, l);
}
QString provider(const QString &o)
{
    static const Entry l[] = {{"vodafone", "^vodafone\\b"}, {"deutschetelekom", "^(deutsche telekom|telekom deutschland|t-mobile|magyar telekom|hrvatski telekom)"}, {"o2", "^(telefonica germany|o2\\b)"}, {"1and1", "^(1&1|1und1)"}, {"orange", "^orange\\b"}, {"verizon", "^verizon"}, {"bt", "^british tele"}, {"sky", "^sky uk"}, {"telenor", "^telenor"}, {"virginmedia", "^virgin media"}, {"ionos", "^ionos"}, {"google", "^google fiber"}}; return pick(o, l);
}
QPixmap logo(const QString &id) { static QHash<QString, QPixmap> have; if (id.isEmpty()) return {}; auto i = have.find(id); if (i == have.end()) i = have.insert(id, QPixmap(":/brands/" + id + ".png")); return *i; }
}
