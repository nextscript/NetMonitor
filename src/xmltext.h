#pragma once
#include <QXmlStreamReader>

// Read the current element without Qt's recursive readElementText path.
// Router and device descriptions are untrusted network input.
namespace xmltext {
inline QString shallow(QXmlStreamReader &x)
{
    QString result; int depth = 1;
    while (!x.atEnd() && depth) {
        const auto token = x.readNext();
        if (token == QXmlStreamReader::StartElement && ++depth > 64) { x.raiseError("XML nesting limit"); return {}; }
        if (token == QXmlStreamReader::EndElement) --depth;
        if (token == QXmlStreamReader::Characters && depth == 1) {
            if (result.size() + x.text().size() > 1 << 16) { x.raiseError("XML text limit"); return {}; }
            result += x.text();
        }
    }
    return result.trimmed();
}
}
