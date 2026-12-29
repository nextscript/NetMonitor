#pragma once
#include "flows.h"
#include <array>
#include <deque>
#include <functional>
#include <memory>

/** Sehr kurze Lastspitzen: Verkehr je Millisekunde statt je Sekunde. */
namespace burst {
using Second = std::array<float, 1000>;             // Byte je Millisekunde
struct Event { qint64 at = 0; int ms = 0; bool out = false; double bytes = 0, peak = 0, average = 0; FlowKey key; double share = 0; int count = 1; /* so viele Spitzen in dieser Sekunde, gemeldet wird die höchste */ QString who; std::shared_ptr<const Second> shape; }; // peak: Byte/s über 5 ms, average: Byte/s der ganzen Sekunde, share: Anteil von key
class Detector {
public:
    static constexpr int Longest = 200, Window = 5;  // länger als 200 ms ist keine Spitze mehr, sondern Last
    double limit[2] = {12.5e6, 12.5e6};              // Byte/s: Download, Upload
    void add(const FlowKey &k, qint64 ts, bool out, quint32 len);
    void tick(qint64 now);                           // schließt die Sekunde ab, wenn nichts mehr kommt
    std::vector<Event> take() { return std::exchange(m_found, {}); } const Second &last(bool out) const { return *m_last[out]; } qint64 lastAt() const { return m_lastAt; }
    std::function<void(qint64 at, const std::shared_ptr<const Second> &down, const std::shared_ptr<const Second> &up, bool partial)> second; // jede abgeschlossene Sekunde; partial: zu viele Pakete, nicht alle gezählt
    double peak(bool out) const;                     // höchster Wert der letzten Sekunde, Byte/s
private:
    void close(); struct Hit { int ms; bool out; quint32 len; FlowKey key; }; std::vector<Hit> m_hits; qint64 m_sec = 0, m_lastAt = 0; bool m_over = false; static inline const std::shared_ptr<const Second> Nothing = std::make_shared<Second>(); std::shared_ptr<const Second> m_last[2]{Nothing, Nothing}; std::vector<Event> m_found;
};
}
