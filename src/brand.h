#pragma once
#include <QString>
class QPixmap;
/** Kleine Logos bekannter Hersteller und Internetanbieter. Nur bei eindeutigem Namen, sonst leer. */
namespace brand { QString maker(const QString &vendor); QString provider(const QString &org); QPixmap logo(const QString &id); }
