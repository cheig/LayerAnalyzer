#include "layanalyzer/analysis/FlowGraph.h"
#include "layanalyzer/projection/ProtocolProjection.h"
#include "layanalyzer/projection/TextEncoding.h"
#include "layanalyzer/projection/TreeFieldReader.h"
#include "layanalyzer/session/ScopedDFilter.h"

namespace {
struct Event {
  std::string source, destination, protocol, summary;
  std::string severity = "none";
  int request = -1;
  double latency = -1;
};

std::string bounded(std::string text, size_t limit = 160) {
  if (text.size() > limit) {
    while (limit > 0 && (text[limit] & 0xc0) == 0x80) --limit;
    text.resize(limit);
    text += "...";
  }
  return text;
}

std::string field(const FieldIndex &fields, const char *name) {
  std::string text;
  fields.find({name}, text);
  return bounded(text, 96);
}

void describe_tcp(const FieldIndex &fields, Event &event) {
  event.protocol = "TCP";
  auto flag = [&](const char *label) {
    if (!event.summary.empty()) event.summary += " ";
    event.summary += label;
  };
  const bool ack = fields.boolean("tcp.flags.ack");
  if (fields.boolean("tcp.flags.syn")) {
    flag(ack ? "SYN-ACK" : "SYN");
    event.severity = "note";
  }
  if (fields.boolean("tcp.flags.fin")) {
    flag("FIN");
    event.severity = "note";
  }
  if (fields.boolean("tcp.analysis.retransmission") ||
      fields.boolean("tcp.analysis.fast_retransmission") ||
      fields.boolean("tcp.analysis.spurious_retransmission")) {
    flag("Retransmission");
    event.severity = "warn";
  }
  if (fields.boolean("tcp.analysis.duplicate_ack")) {
    flag("DupACK");
    event.severity = "warn";
  }
  const bool reset = fields.boolean("tcp.flags.reset");
  if (fields.boolean("tcp.analysis.zero_window") ||
      (!reset && fields.integer({"tcp.window_size_value"}) == 0)) {
    flag("ZeroWindow");
    event.severity = "warn";
  }
  if (reset) {
    flag("RST");
    event.severity = "error";
  }
  const int length = fields.integer({"tcp.len"});
  if (event.summary.empty() && ack) flag("ACK");
  if (length > 0) event.summary += " Len=" + std::to_string(length);
  if (event.summary.empty()) event.summary = "Segment";
}

void describe_dns(const FieldIndex &fields, Event &event) {
  event.protocol = "DNS";
  const bool response = fields.boolean("dns.flags.response");
  event.summary = response ? "Response" : "Query";
  const int code = fields.integer({"dns.flags.rcode"});
  if (response) {
    event.request = fields.integer({"dns.response_to"});
    event.latency = fields.real({"dns.time"});
    if (code > 0) {
      event.summary += " RCODE=" + std::to_string(code);
      event.severity = "warn";
    }
  }
  event.summary += " " + field(fields, "dns.id") + " " + field(fields, "dns.qry.name");
}

std::string handshake(int type) {
  switch (type) {
    case 1: return "Client Hello";
    case 2: return "Server Hello";
    case 4: return "New Session Ticket";
    case 8: return "Encrypted Extensions";
    case 11: return "Certificate";
    case 12: return "Server Key Exchange";
    case 13: return "Certificate Request";
    case 14: return "Server Hello Done";
    case 15: return "Certificate Verify";
    case 16: return "Client Key Exchange";
    case 20: return "Finished";
    case 24: return "Key Update";
    default: return "Handshake " + std::to_string(type);
  }
}

bool describe_web(const FieldIndex &fields, Event &event) {
  const auto method = field(fields, "http.request.method");
  const int status = fields.integer({"http.response.code"});
  if (!method.empty() || status >= 0) {
    event.protocol = "HTTP";
    event.summary = status >= 0 ? "Response " + std::to_string(status) : "Request " + method;
    if (status >= 400) event.severity = "error";
    if (status >= 0) {
      event.request = fields.integer({"http.request_in"});
      event.latency = fields.real({"http.time"});
    }
    return true;
  }
  event.protocol = "TLS";
  if (fields.values.count("tls.alert_message") || fields.values.count("tls.alert_message.desc")) {
    event.summary = "Alert";
    event.severity = "error";
    return true;
  }
  std::vector<std::string> types;
  fields.collect({"tls.handshake.type"}, types, 8);
  for (const auto &type : types) {
    if (!event.summary.empty()) event.summary += ", ";
    event.summary += handshake(static_cast<int>(strtol(type.c_str(), nullptr, 0)));
  }
  if (!event.summary.empty()) event.severity = "note";
  return !event.summary.empty();
}

bool describe_cellular(const FieldIndex &fields, const packet_info &packet, Event &event) {
  auto has = [&](const char *name) { return fields.values.count(name) != 0; };
  const bool access = has("ngap") || has("s1ap");
  const bool radio = has("nr-rrc") || has("lte-rrc");
  const bool nas5 = has("nas_5gs") || has("nas-5gs");
  const bool nas = nas5 || has("nas_eps") || has("nas-eps");
  if (access) event.protocol = has("ngap") ? "NGAP" : "S1AP";
  else if (radio) event.protocol = has("nr-rrc") ? "NR RRC" : "LTE RRC";
  else if (nas) event.protocol = nas5 ? "5GS NAS" : "EPS NAS";
  else if (has("pfcp")) event.protocol = "PFCP";
  else if (has("gtpv2") || (has("gtp") && (packet.srcport == 2123 || packet.destport == 2123))) {
    event.protocol = "GTP-C";
  } else return false;
  if ((access || radio) && nas) event.protocol += nas5 ? " / 5GS NAS" : " / EPS NAS";
  if (access || radio || nas) {
    int direction = fields.integer({"exported_pdu.p2p_dir"}, packet.link_dir);
    const auto message = lowercase_copy(event.summary);
    if (access) {
      if (message.find("uplink") != std::string::npos || message.find("initialue") != std::string::npos ||
          message.find("ngsetuprequest") != std::string::npos ||
          message.find("s1setuprequest") != std::string::npos) direction = P2P_DIR_UL;
      if (message.find("downlink") != std::string::npos || message.find("paging") != std::string::npos ||
          message.find("ngsetupresponse") != std::string::npos ||
          message.find("s1setupresponse") != std::string::npos) direction = P2P_DIR_DL;
    }
    if (direction == P2P_DIR_UL || direction == P2P_DIR_DL) {
      event.source = access ? "RAN" : "UE";
      event.destination = radio && !access ? "RAN" : "Core";
      if (direction == P2P_DIR_DL) std::swap(event.source, event.destination);
    }
  }
  if (contains_case_insensitive(event.summary, "reject") || contains_case_insensitive(event.summary, "failure")) {
    event.severity = "error";
  }
  return true;
}

struct Graph {
  int max_nodes, max_events;
  std::vector<std::string> nodes;
  json events = json::array();
  bool merged = false;
  bool truncated = false;
  std::map<int, size_t> by_frame;
  using Endpoint = std::pair<std::string, uint32_t>;
  struct PendingHeaders {
    size_t row;
    Endpoint sender;
  };
  std::map<int, Endpoint> http2_clients;
  std::map<std::pair<int, int>, PendingHeaders> http2_requests;

  size_t lane(const std::string &address) {
    auto label = address.empty() ? "?" : bounded(address, 96);
    auto found = std::find(nodes.begin(), nodes.end(), label);
    if (found != nodes.end()) return found - nodes.begin();
    if (nodes.size() >= max_nodes) {
      merged = true;
      nodes.back() = "...";
      return nodes.size() - 1;
    }
    nodes.push_back(label);
    return nodes.size() - 1;
  }

  void append(int frame, double time, const Event &event, size_t request_row = SIZE_MAX) {
    if (events.size() >= max_events) {
      truncated = true;
      return;
    }
    json row = {{"frameNumber", frame}, {"relTimeSec", time},
                {"srcNode", lane(event.source)}, {"dstNode", lane(event.destination)},
                {"protocol", bounded(event.protocol, 48)}, {"summary", bounded(event.summary)},
                {"severity", event.severity}};
    double latency = event.latency;
    if (request_row == SIZE_MAX && event.request > 0) {
      auto match = by_frame.find(event.request);
      if (match != by_frame.end()) request_row = match->second;
    }
    if (request_row < events.size()) {
      auto &request = events[request_row];
      request["peerFrame"] = frame;
      row["peerFrame"] = event.request;
      if (latency < 0) latency = time - request["relTimeSec"].get<double>();
    }
    if (latency >= 0 && std::isfinite(latency)) row["latencyMs"] = latency * 1000.0;
    by_frame[frame] = events.size();
    events.push_back(std::move(row));
  }

  void inspect_http2(proto_node *node, int tcp, const Endpoint &sender, int frame,
                     double time, const Event &endpoints) {
    for (auto *child = node->first_child; child && !truncated; child = child->next) {
      auto *item = PITEM_FINFO(child);
      if (!item || !item->hfinfo || !item->hfinfo->abbrev || strcmp(item->hfinfo->abbrev, "http2.streamid")) {
        if (child->first_child) inspect_http2(child, tcp, sender, frame, time, endpoints);
        continue;
      }
      FieldIndex headers(node);
      const int stream = headers.integer({"http2.streamid"});
      if (stream <= 0 || headers.integer({"http2.type"}) != 1) return;
      const int status = headers.integer({"http2.headers.status"});
      const auto method = field(headers, "http2.headers.method");
      const auto client = http2_clients.find(tcp);
      const auto key = std::make_pair(tcp, stream);
      const auto pending = http2_requests.find(key);
      const bool paired = pending != http2_requests.end() && pending->second.sender != sender;
      const bool from_client = client != http2_clients.end() && client->second == sender;
      Event event = endpoints;
      event.protocol = "HTTP/2";
      if (status >= 0 || paired) {
        event.summary = "Response";
        if (status >= 0) event.summary += " " + std::to_string(status);
        if (status >= 400) event.severity = "error";
      } else if (!method.empty() || from_client) {
        event.summary = method.empty() ? "Request" : "Request " + method;
      } else {
        event.summary = "HEADERS";
      }
      event.summary += " [" + std::to_string(stream) + "]";
      if (paired) {
        event.request = events[pending->second.row]["frameNumber"].get<int>();
        append(frame, time, event, pending->second.row);
        if (status < 0 || status >= 200) http2_requests.erase(pending);
      } else {
        if (tcp >= 0 && status < 0 && (stream & 1) &&
            (client == http2_clients.end() || from_client)) {
          http2_requests.emplace(key, PendingHeaders{events.size(), sender});
        }
        append(frame, time, event);
      }
      return;
    }
  }

  void inspect(DissectedFrame &frame, int number, double time, const std::string &mode) {
    auto &packet = frame.edt->pi;
    FieldIndex fields(frame.edt->tree);
    Event event;
    event.source = address_text(&packet.net_src, false);
    event.destination = address_text(&packet.net_dst, false);
    if (event.source.empty()) event.source = address_text(&packet.src, false);
    if (event.destination.empty()) event.destination = address_text(&packet.dst, false);
    if (mode == "tcp") {
      if (!fields.values.count("tcp")) return;
      describe_tcp(fields, event);
    } else if (mode == "dns") {
      if (!fields.values.count("dns.flags.response")) return;
      describe_dns(fields, event);
    } else if (mode == "web") {
      if (fields.values.count("http2")) {
        const int tcp = fields.integer({"tcp.stream"});
        const Endpoint sender{event.source, packet.srcport};
        if (tcp >= 0 && fields.values.count("http2.magic") && http2_clients.size() < max_events) {
          http2_clients[tcp] = sender;
        }
        inspect_http2(frame.edt->tree, tcp, sender, number, time, event);
        return;
      }
      if (!describe_web(fields, event)) return;
    } else {
      event.protocol = resolve_protocol_label(&packet, safe_col_text(&frame.cinfo, COL_PROTOCOL), frame.edt->tree);
      event.summary = layanalyzer::projection::column_to_display_utf8(safe_col_text(&frame.cinfo, COL_INFO));
      if (mode == "cellular" || (event.source.empty() && event.destination.empty())) {
        if (!describe_cellular(fields, packet, event) && mode == "cellular") return;
      }
    }
    append(number, time, event);
  }
};
}

json build_flow_graph(WiresharkSession *session, const std::string &mode,
                      int max_nodes, int max_events, const std::string &selection,
                      const std::function<bool()> &cancelled) {
  if (mode != "all" && mode != "tcp" && mode != "web" && mode != "dns" && mode != "cellular") {
    return {{"error", "Unknown flow graph mode"}};
  }
  Graph graph{std::clamp(max_nodes, 1, 32), std::clamp(max_events, 1, 2000)};
  ScopedDFilter filter(session);
  if (!selection.empty()) {
    std::lock_guard<std::mutex> lock(session->dissect_mutex);
    ScopedDfError error;
    dfilter_t *compiled = nullptr;
    if (!dfilter_compile(selection.c_str(), &compiled, &error.value) || !compiled) {
      return {{"error", "Invalid flow selection"}};
    }
    filter.reset(compiled);
  }
  const int count = filter.get() ? static_cast<int>(session->frame_offsets.size()) : visible_frame_count(session);
  for (int index = 0; index < count && !graph.truncated; ++index) {
    if (cancelled()) return {{"cancelled", true}};
    const int frame_index = filter.get() ? index : visible_frame_at(session, index);
    if (frame_index < 0) return {{"cancelled", true}};
    std::unique_lock<std::mutex> lock(session->dissect_mutex);
    DissectedFrame frame;
    if (!dissect_frame(session, frame_index, TRUE, TRUE, filter.get(), frame)) {
      return {{"error", "Failed to read flow frame"}};
    }
    if (filter.get() && !dfilter_apply_edt(filter.get(), frame.edt)) continue;
    const long double delta = static_cast<long double>(session->capture_nanos[frame_index]) - session->capture_nanos.front();
    graph.inspect(frame, frame_index + 1, static_cast<double>(delta / 1e9L), mode);
  }
  return {{"nodes", graph.nodes}, {"events", std::move(graph.events)}, {"nodesMerged", graph.merged},
          {"eventsTruncated", graph.truncated}, {"truncated", graph.merged || graph.truncated}};
}
