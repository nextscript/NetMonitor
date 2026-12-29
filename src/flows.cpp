#include "flows.h"
#include <QObject>

size_t qHash(const FlowKey &k, size_t seed) noexcept { return qHashMulti(seed, k.proto, k.lip, k.lport, k.rip, k.rport); }

QString ProcInfo::label() const
{
    QString n = exe; if (n.endsWith(".exe", Qt::CaseInsensitive)) n.chop(4);
    return service.isEmpty() ? n : n + QStringLiteral(" · ") + service;
}
QString Flow::label() const
{
    if (!proc.exe.isEmpty()) return proc.label();
    if (hasPid) return QObject::tr("Prozess %1").arg(proc.pid);
    if (key.proto == 1 || key.proto == 58) return QStringLiteral("Ping (ICMP)");
    return key.proto == 6 || key.proto == 17 ? QObject::tr("Nicht zugeordnet") : QObject::tr("Netzwerkprotokoll");
}
void RtpTrack::add(const Packet::Rtp &r, qint64 ts)
{
    if (r.control) { for (auto &x : ctl) if (x.second && x.first == r.ssrc) { ++x.second; return; } ctl[size_t(next++ & 3)] = {r.ssrc, 1}; return; }
    Source *old = &s[0];
    for (auto &x : s) { if (x.got && x.ssrc == r.ssrc) { const int d = quint16(r.seq - x.seq); x.last = ts; if (d == 0 || d > 65000) return; if (d > 100) { x.hits = std::max(0, x.hits - 4); x.seq = r.seq; return; } x.lost += quint32(d - 1); ++x.got; ++x.hits; x.seq = r.seq; type = r.type; return; } if (x.last < old->last) old = &x; }
    *old = {r.ssrc, r.seq, 0, 1, 0, ts};
}
void SpeakTrack::add(const Packet::Speak &p, bool out, qint64 ts)
{
    const quint8 type = out ? p.out : p.in, kind = type & 15; const bool same = p.mac == mac; mac = p.mac; if (same && (type == 0x84 || type == 0x85)) { ping.add({kind, p.seq, kind}, ts); return; } if (same || kind > 1 || (type & 16)) return; // 0 Sprache, 1 Flüstern; feste erste Bytes gehören zu anderen Protokollen
    t.add({kind, p.seq, quint32(kind) << 16 | (out ? p.client : 0u)}, ts);
}
bool callProgram(const QString &exe)
{
    static const QSet<QString> l{"discord", "discordptb", "discordcanary", "vesktop", "ms-teams", "teams", "skype", "lync", "zoom", "cpthost", "telegram", "ayugram", "whatsapp", "whatsapp.root", "signal", "viber", "teamspeak", "ts3client_win64", "ts3client_win32", "mumble", "ventrilo", "ciscocollabhost", "webex", "webexhost", "slack", "element", "guilded", "jitsi meet", "linphone", "microsip", "zoiper5", "3cxsoftphone", "ringcentral", "g2mcomm", "gotomeeting", "line", "wire", "threema", "kakaotalk", "wechat", "weixin", "qq", "facetime", "messenger", "session", "tox", "qtox", "jami", "stoat", "revolt"};
    QString n = exe.toLower(); if (n.endsWith(".exe")) n.chop(4); return l.contains(n);
}
double RtpTrack::loss() const { double g = 0, l = 0; for (const auto &x : s) if (x.hits >= 12) { g += x.got; l += x.lost; } return g ? 100 * l / (g + l) : -1; }
QString Flow::rtpKind() const
{
    if (teamspeak()) return QObject::tr("Sprache"); const double n = double(pd + pu); return n && double(down + up) / n > 450 ? QObject::tr("Video") : QObject::tr("Sprache");
}
QString Flow::service() const
{
    if (realtime()) return QObject::tr("Echtzeit (%1)").arg(rtpKind());
    static const QHash<quint16, QString> names{{21, "FTP"}, {22, "SSH"}, {25, "SMTP"}, {53, "DNS"}, {67, "DHCP"}, {68, "DHCP"}, {80, "HTTP"}, {123, "NTP"}, {137, "NetBIOS"}, {138, "NetBIOS"}, {143, "IMAP"}, {443, "HTTPS"}, {445, "SMB"}, {465, "SMTPS"}, {587, "SMTP"}, {853, "DNS (TLS)"}, {993, "IMAPS"}, {995, "POP3S"}, {1080, "SOCKS"}, {1883, "MQTT"}, {1900, "UPnP"}, {3389, "Remotedesktop"}, {3478, "STUN"}, {5222, "XMPP"}, {5228, "Google Push"}, {5353, "mDNS"}, {5355, "LLMNR"}, {8080, "HTTP"}, {27015, "Steam"}};
    if (key.proto != 6 && key.proto != 17) return protoName(key.proto);
    for (quint16 p : {key.rport, key.lport}) if (auto it = names.find(p); it != names.end()) return p == 3389 ? QObject::tr("Remotedesktop") : *it;
    return QStringLiteral("%1 %2").arg(protoName(key.proto)).arg(key.rport);
}
QString Flow::place() const { return scope == Scope::Lan ? QObject::tr("Heimnetz") : scope == Scope::Multicast ? QObject::tr("Rundruf") : geo.place(); }

void FlowTable::clear() { m_flows.clear(); m_packets.clear(); m_listen.clear(); m_lastTick = 0; }

void FlowTable::setName(const Ip &ip, const QString &name)
{
    if (!m_names.contains(ip)) m_nameOrder.push_back(ip);
    m_names[ip] = name;
    if (m_nameOrder.size() > 20000) { m_names.remove(m_nameOrder.front()); m_nameOrder.pop_front(); }
}

FlowPtr FlowTable::flow(const FlowKey &k, qint64 now)
{
    FlowPtr &f = m_flows[k];
    if (!f) {
        f = std::make_shared<Flow>();
        f->id = m_next++; f->key = k; f->scope = scopeOf(k.rip); f->first = f->last = now; f->host = m_names.value(k.rip);
        if (geo) f->geo = geo(k.rip);
        m_unassigned |= k.proto == 6 || k.proto == 17;
    }
    return f;
}

void FlowTable::add(const Packet &p)
{
    if (p.dns && p.dns->response) for (const Ip &ip : p.dns->ips) setName(ip, p.dns->name);
    const bool out = local.contains(p.src);
    const FlowPtr f = flow(out ? FlowKey{p.proto, p.src, p.sport, p.dst, p.dport} : FlowKey{p.proto, p.dst, p.dport, p.src, p.sport}, p.ts);
    f->last = p.ts;
    (out ? f->up : f->down) += p.len; ++(out ? f->pu : f->pd);
    if (p.rtp) f->rtp[out].add(*p.rtp, p.ts); if (p.speak) f->speak[out].add(*p.speak, out, p.ts);
    if (!p.sni.isEmpty() && out) { f->host = p.sni; setName(p.dst, p.sni); }
    if (p.proto == 6) {
        if ((p.flags & (SYN | ACK)) == SYN) { f->origin = out ? Origin::Out : Origin::In; f->closed = false; }
        if (p.flags & (FIN | RST)) f->closed = true;
    }
    // Ohne beobachteten Aufbau: lauscht der PC auf dem Port, kam die Verbindung von außen.
    if (f->origin == Origin::Unknown)
        f->origin = p.proto == 6 ? (m_listen.contains(f->key.lport) ? Origin::In : Origin::Out) : (out ? Origin::Out : Origin::In);
    if (m_packets.size() < 400) {
        const QString info = p.dns ? (p.dns->response ? QObject::tr("DNS-Antwort: ") : QObject::tr("DNS-Frage: ")) + p.dns->name : p.sni.isEmpty() ? QString() : QObject::tr("TLS-Start: ") + p.sni;
        m_packets.push_back({p.ts, out, p.len, p.flags, info, f});
    }
}

void FlowTable::assign(Flow &f, quint32 pid)
{
    if (!f.proc.exe.isEmpty() || !pid) return;
    f.hasPid = true;
    if (auto it = m_owner.find(f.key.lport); it != m_owner.end() && f.key.proto == 6) { f.proc = it->proc; f.host = it->host; f.via = it->via; f.decided = true; return; }
    f.proc.pid = pid;
    if (procInfo) f.proc = procInfo(pid);
}

void FlowTable::applyConnections(const std::vector<ConnRow> &rows, qint64 now)
{
    m_listen.clear();
    QHash<quint16, quint32> udpAny; QHash<std::pair<Ip, quint16>, quint32> udp; QSet<FlowKey> seen;
    for (const ConnRow &r : rows) {
        if (r.proto == 17) { udp[{r.lip, r.lport}] = r.pid; if (!udpAny.contains(r.lport)) udpAny[r.lport] = r.pid; }
        else if (r.listening) m_listen.insert(r.lport);
    }
    for (const ConnRow &r : rows) {
        if (r.proto != 6 || r.listening || !r.pid || !local.contains(r.lip)) continue;
        const FlowPtr f = flow({6, r.lip, r.lport, r.rip, r.rport}, now);
        seen.insert(f->key); f->inTable = true; assign(*f, r.pid);
        if (f->origin == Origin::Unknown) f->origin = m_listen.contains(r.lport) ? Origin::In : Origin::Out;
    }
    for (const FlowPtr &f : std::as_const(m_flows)) {
        if (f->key.proto == 6 && f->inTable && !seen.contains(f->key)) { f->inTable = false; f->closed = true; }
        if (f->key.proto == 17 && f->proc.exe.isEmpty()) assign(*f, udp.value({f->key.lip, f->key.lport}, udpAny.value(f->key.lport)));
        if (f->host.isEmpty()) f->host = m_names.value(f->key.rip);
    }
}

void FlowTable::tick(qint64 now)
{
    const double dt = m_lastTick ? std::max(0.2, (now - m_lastTick) / 1000.0) : 1.0; m_lastTick = now;
    for (auto it = m_flows.begin(); it != m_flows.end();) {
        Flow &f = **it;
        f.rd = double(f.down - f.d0) / dt; f.ru = double(f.up - f.u0) / dt; f.d0 = f.down; f.u0 = f.up;
        if (f.key.proto == 17 && f.steady < 5) { const quint64 n = f.pd + f.pu; const double rate = double(n - f.n0) / dt; f.n0 = n; if (rate >= 15 && f.key.rport != 443 && f.key.rport != 53 && callProgram(f.proc.exe)) ++f.steady; else f.steady = 0; } // fünf Sekunden am Stück
        if (!f.inTable && now - f.last > (f.closed ? 15000 : 60000)) it = m_flows.erase(it); else ++it;
    }
}
