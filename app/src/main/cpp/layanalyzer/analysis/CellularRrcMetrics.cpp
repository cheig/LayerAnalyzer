// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#include "layanalyzer/analysis/CellularRrcMetrics.h"
#include "layanalyzer/projection/TextEncoding.h"
#include "layanalyzer/projection/TreeFieldReader.h"
#include "layanalyzer/session/ScopedDFilter.h"
#include <optional>

namespace {

enum class RrcRat { None, Lte, Nr };

struct CellMetricsAcc {
  RrcRat rat = RrcRat::None;
  bool is_serving = false;
  std::optional<int> pci;
  std::optional<int> arfcn;
  std::optional<int> rsrp_index;
  std::optional<int> rsrq_index;
  std::optional<int> sinr_index;
  std::string field_abbrev;

  bool has_any_metric() const {
    return rsrp_index.has_value() || rsrq_index.has_value() || sinr_index.has_value();
  }

  void merge_missing(const CellMetricsAcc &other) {
    if (rat == RrcRat::None) rat = other.rat;
    if (!pci.has_value() && other.pci.has_value()) pci = other.pci;
    if (!arfcn.has_value() && other.arfcn.has_value()) arfcn = other.arfcn;
    if (!rsrp_index.has_value() && other.rsrp_index.has_value()) {
      rsrp_index = other.rsrp_index;
      if (field_abbrev.empty()) field_abbrev = other.field_abbrev;
    }
    if (!rsrq_index.has_value() && other.rsrq_index.has_value()) {
      rsrq_index = other.rsrq_index;
      if (field_abbrev.empty()) field_abbrev = other.field_abbrev;
    }
    if (!sinr_index.has_value() && other.sinr_index.has_value()) {
      sinr_index = other.sinr_index;
      if (field_abbrev.empty()) field_abbrev = other.field_abbrev;
    }
  }
};

struct RrcEventDraft {
  RrcRat rat = RrcRat::None;
  std::string event_type;
  bool is_handover = false;
  bool is_serving = true;
  std::optional<int> pci;
  std::optional<int> arfcn;
  std::optional<int> meas_id;
  std::string event_tag;
  std::string field_abbrev;
  std::optional<int> rsrp_index;
  std::optional<int> rsrq_index;
  std::optional<int> sinr_index;
};

struct TreeWalkContext {
  RrcRat rat = RrcRat::None;
  bool in_meas_config = false;
  bool in_meas_results = false;
  bool in_serving_mo = false;
  bool in_neigh_list = false;
  bool in_rs_index_results = false;
  bool in_cell_results = false;
  bool in_mobility_ctrl = false;
  bool in_reconfig_with_sync = false;
  std::optional<int> scope_arfcn;
  CellMetricsAcc *active_cell = nullptr;
};

struct FrameExtraction {
  std::vector<CellMetricsAcc> samples;
  std::optional<RrcEventDraft> event;
  std::optional<int> meas_id;
  std::string meas_event_tag;
  RrcRat detected_rat = RrcRat::None;
  CellMetricsAcc pcell_acc;
  CellMetricsAcc fallback_serving_acc;
  CellMetricsAcc fallback_neigh_acc;
  bool has_pcell_acc = false;
};

bool starts_with(const std::string &text, const char *prefix) {
  const size_t len = strlen(prefix);
  return text.size() >= len && text.compare(0, len, prefix) == 0;
}

bool contains(const std::string &text, const char *needle) {
  return text.find(needle) != std::string::npos;
}

bool read_finfo_int(field_info *finfo, int &out) {
  if (!finfo || !finfo->value) return false;
  const ftenum_t ft = fvalue_type_ftenum(finfo->value);
  if (FT_IS_INT32(ft)) {
    out = static_cast<int>(fvalue_get_sinteger(finfo->value));
    return true;
  }
  if (FT_IS_UINT32(ft) || ft == FT_BOOLEAN) {
    const guint32 val = fvalue_get_uinteger(finfo->value);
    if (val <= static_cast<guint32>(std::numeric_limits<int>::max())) {
      out = static_cast<int>(val);
      return true;
    }
    return false;
  }
  if (FT_IS_INT64(ft)) {
    const gint64 val = fvalue_get_sinteger64(finfo->value);
    if (val >= std::numeric_limits<int>::min() && val <= std::numeric_limits<int>::max()) {
      out = static_cast<int>(val);
      return true;
    }
    return false;
  }
  if (FT_IS_UINT64(ft)) {
    const guint64 val = fvalue_get_uinteger64(finfo->value);
    if (val <= static_cast<guint64>(std::numeric_limits<int>::max())) {
      out = static_cast<int>(val);
      return true;
    }
    return false;
  }
  const std::string raw = trim_copy(get_filter_value(finfo));
  if (raw.empty()) return false;
  char *end = nullptr;
  const long parsed = strtol(raw.c_str(), &end, 0);
  if (end == raw.c_str() || parsed < std::numeric_limits<int>::min() ||
      parsed > std::numeric_limits<int>::max()) {
    return false;
  }
  out = static_cast<int>(parsed);
  return true;
}

std::string rat_wire(RrcRat rat) {
  switch (rat) {
    case RrcRat::Lte: return "LTE";
    case RrcRat::Nr: return "NR";
    case RrcRat::None: return "";
  }
  return "";
}

std::string detect_event_tag_from_text(const std::string &lower_text) {
  static constexpr const char *kTags[] = {
      "eventa1", "eventa2", "eventa3", "eventa4", "eventa5", "eventa6",
      "eventb1", "eventb2"
  };
  static constexpr const char *kNames[] = {
      "A1", "A2", "A3", "A4", "A5", "A6", "B1", "B2"
  };
  for (size_t i = 0; i < sizeof(kTags) / sizeof(kTags[0]); ++i) {
    if (contains(lower_text, kTags[i])) return kNames[i];
  }
  static constexpr const char *kSpacedTags[] = {
      "event a1", "event a2", "event a3", "event a4", "event a5", "event a6",
      "event b1", "event b2"
  };
  for (size_t i = 0; i < sizeof(kSpacedTags) / sizeof(kSpacedTags[0]); ++i) {
    if (contains(lower_text, kSpacedTags[i])) return kNames[i];
  }
  return "";
}

bool is_lte_rsrp_field(const std::string &abbrev) {
  return abbrev == "lte-rrc.rsrpresult" ||
         abbrev == "lte-rrc.rsrpresultscell_r10" ||
         abbrev == "lte-rrc.rsrpresult_r15" ||
         starts_with(abbrev, "lte-rrc.rsrpresult_");
}

bool is_lte_rsrq_field(const std::string &abbrev) {
  return abbrev == "lte-rrc.rsrqresult" ||
         abbrev == "lte-rrc.rsrqresult_v1250" ||
         abbrev == "lte-rrc.rsrqresultscell_r10" ||
         abbrev == "lte-rrc.rsrqresultscell_v1250" ||
         starts_with(abbrev, "lte-rrc.rsrqresult_");
}

bool is_lte_sinr_field(const std::string &abbrev) {
  return abbrev == "lte-rrc.rs_sinr_result_r13" ||
         abbrev == "lte-rrc.sinrresult_r13" ||
         abbrev == "lte-rrc.rs_sinr_resultscell_r13" ||
         starts_with(abbrev, "lte-rrc.rs_sinr_result");
}

bool is_lte_pci_field(const std::string &abbrev) {
  return abbrev == "lte-rrc.physcellid" ||
         abbrev == "lte-rrc.physcellid_r9" ||
         abbrev == "lte-rrc.physcellid_r10" ||
         abbrev == "lte-rrc.targetphyscellid";
}

bool is_lte_arfcn_field(const std::string &abbrev) {
  return abbrev == "lte-rrc.dl_carrierfreq" ||
         abbrev == "lte-rrc.dl_carrierfreq_r9" ||
         abbrev == "lte-rrc.carrierfreq" ||
         abbrev == "lte-rrc.carrierfreq_r9" ||
         abbrev == "lte-rrc.carrierfreq_r10";
}

bool is_nr_rsrp_field(const std::string &abbrev) {
  return abbrev == "nr-rrc.rsrp";
}

bool is_nr_rsrq_field(const std::string &abbrev) {
  return abbrev == "nr-rrc.rsrq";
}

bool is_nr_sinr_field(const std::string &abbrev) {
  return abbrev == "nr-rrc.sinr";
}

bool is_nr_pci_field(const std::string &abbrev) {
  return abbrev == "nr-rrc.physcellid" ||
         abbrev == "nr-rrc.eutra_physcellid";
}

bool is_nr_arfcn_field(const std::string &abbrev) {
  return abbrev == "nr-rrc.absolutefrequencyssb" ||
         abbrev == "nr-rrc.carrierfreq";
}

void assign_event(FrameExtraction &out, const RrcEventDraft &candidate) {
  if (!out.event.has_value()) {
    out.event = candidate;
    return;
  }
  // 同一帧若同时出现次级字段，优先保留非 MeasurementReport 或带 is_handover 的事件，并合并字段。
  auto &existing = *out.event;
  if (candidate.is_handover && !existing.is_handover) {
    existing.is_handover = true;
    if (candidate.pci.has_value()) existing.pci = candidate.pci;
    if (candidate.arfcn.has_value()) existing.arfcn = candidate.arfcn;
    if (!candidate.field_abbrev.empty()) existing.field_abbrev = candidate.field_abbrev;
  }
  if (!existing.pci.has_value() && candidate.pci.has_value()) existing.pci = candidate.pci;
  if (!existing.arfcn.has_value() && candidate.arfcn.has_value()) existing.arfcn = candidate.arfcn;
  if (!existing.meas_id.has_value() && candidate.meas_id.has_value()) existing.meas_id = candidate.meas_id;
  if (existing.event_tag.empty() && !candidate.event_tag.empty()) existing.event_tag = candidate.event_tag;
}

void inspect_event_node(const std::string &abbrev, const std::string &raw_abbrev,
                        field_info *finfo, const TreeWalkContext &ctx,
                        FrameExtraction &out) {
  if (abbrev.empty()) return;

  if (abbrev == "lte-rrc.measid" || abbrev == "nr-rrc.measid") {
    int mid = -1;
    if (read_finfo_int(finfo, mid) && mid >= 0) {
      out.meas_id = mid;
    }
  }

  if (out.meas_event_tag.empty()) {
    std::string tag = detect_event_tag_from_text(abbrev);
    if (tag.empty() && finfo) {
      tag = detect_event_tag_from_text(lowercase_copy(get_node_text(finfo)));
    }
    if (!tag.empty()) out.meas_event_tag = tag;
  }

  const RrcRat rat = ctx.rat != RrcRat::None ? ctx.rat : out.detected_rat;
  if (rat == RrcRat::None) return;

  // RRC 连接与移动性消息识别（排除 Complete 后缀以避免将确认消息误判为重配本身）
  if (abbrev == "lte-rrc.rrcconnectionsetup_element" ||
      abbrev == "lte-rrc.rrcconnectionsetup" ||
      abbrev == "nr-rrc.rrcsetup_element" ||
      abbrev == "nr-rrc.rrcsetup") {
    RrcEventDraft ev;
    ev.rat = rat;
    ev.event_type = "RRCSetup";
    ev.field_abbrev = raw_abbrev;
    assign_event(out, ev);
  } else if (abbrev == "lte-rrc.rrcconnectionreconfiguration_element" ||
             abbrev == "lte-rrc.rrcconnectionreconfiguration" ||
             abbrev == "nr-rrc.rrcreconfiguration_element" ||
             abbrev == "nr-rrc.rrcreconfiguration") {
    RrcEventDraft ev;
    ev.rat = rat;
    ev.event_type = "RRCReconfiguration";
    ev.field_abbrev = raw_abbrev;
    assign_event(out, ev);
  } else if (abbrev == "lte-rrc.mobilitycontrolinfo_element" ||
             abbrev == "lte-rrc.mobilitycontrolinfo" ||
             abbrev == "nr-rrc.reconfigurationwithsync_element" ||
             abbrev == "nr-rrc.reconfigurationwithsync") {
    RrcEventDraft ev;
    ev.rat = rat;
    ev.event_type = "RRCReconfiguration";
    ev.is_handover = true;
    ev.field_abbrev = raw_abbrev;
    assign_event(out, ev);
  } else if (abbrev == "lte-rrc.rrcconnectionreestablishment_element" ||
             abbrev == "lte-rrc.rrcconnectionreestablishment" ||
             abbrev == "nr-rrc.rrcreestablishment_element" ||
             abbrev == "nr-rrc.rrcreestablishment") {
    RrcEventDraft ev;
    ev.rat = rat;
    ev.event_type = "RRCReestablishment";
    ev.field_abbrev = raw_abbrev;
    assign_event(out, ev);
  } else if (abbrev == "lte-rrc.rrcconnectionrelease_element" ||
             abbrev == "lte-rrc.rrcconnectionrelease" ||
             abbrev == "nr-rrc.rrcrelease_element" ||
             abbrev == "nr-rrc.rrcrelease") {
    RrcEventDraft ev;
    ev.rat = rat;
    ev.event_type = "RRCRelease";
    ev.field_abbrev = raw_abbrev;
    assign_event(out, ev);
  } else if (abbrev == "lte-rrc.measurementreport_element" ||
             abbrev == "lte-rrc.measurementreport" ||
             abbrev == "nr-rrc.measurementreport_element" ||
             abbrev == "nr-rrc.measurementreport") {
    RrcEventDraft ev;
    ev.rat = rat;
    ev.event_type = "MeasurementReport";
    ev.field_abbrev = raw_abbrev;
    assign_event(out, ev);
  }

  // 在同步重配 / 切换子树中提取目标 PCI 与目标频点
  if (ctx.in_mobility_ctrl || ctx.in_reconfig_with_sync) {
    int val = -1;
    if (read_finfo_int(finfo, val) && val >= 0) {
      if ((rat == RrcRat::Lte && is_lte_pci_field(abbrev)) ||
          (rat == RrcRat::Nr && is_nr_pci_field(abbrev))) {
        if (!out.event.has_value()) {
          RrcEventDraft ev;
          ev.rat = rat;
          ev.event_type = "RRCReconfiguration";
          ev.is_handover = true;
          ev.field_abbrev = raw_abbrev;
          assign_event(out, ev);
        }
        out.event->pci = val;
      } else if ((rat == RrcRat::Lte && is_lte_arfcn_field(abbrev)) ||
                 (rat == RrcRat::Nr && is_nr_arfcn_field(abbrev))) {
        if (!out.event.has_value()) {
          RrcEventDraft ev;
          ev.rat = rat;
          ev.event_type = "RRCReconfiguration";
          ev.is_handover = true;
          ev.field_abbrev = raw_abbrev;
          assign_event(out, ev);
        }
        out.event->arfcn = val;
      }
    }
  }
}

void walk_rrc_tree(proto_node *node, const TreeWalkContext &parent_ctx,
                   bool parent_is_cell_list, FrameExtraction &out) {
  if (!node) return;
  for (proto_node *child = node->first_child; child; child = child->next) {
    field_info *finfo = PITEM_FINFO(child);
    std::string raw_abbrev;
    std::string abbrev;
    if (finfo && finfo->hfinfo && finfo->hfinfo->abbrev) {
      raw_abbrev = finfo->hfinfo->abbrev;
      abbrev = lowercase_copy(raw_abbrev);
    }

    TreeWalkContext ctx = parent_ctx;
    if (abbrev == "lte-rrc" || starts_with(abbrev, "lte-rrc.")) {
      ctx.rat = RrcRat::Lte;
      if (out.detected_rat == RrcRat::None) out.detected_rat = RrcRat::Lte;
    } else if (abbrev == "nr-rrc" || starts_with(abbrev, "nr-rrc.")) {
      ctx.rat = RrcRat::Nr;
      if (out.detected_rat == RrcRat::None) out.detected_rat = RrcRat::Nr;
    }

    if (contains(abbrev, "measconfig") || contains(abbrev, "reportconfig") ||
        contains(abbrev, "quantityconfig")) {
      ctx.in_meas_config = true;
    }
    if (contains(abbrev, "measresults")) {
      ctx.in_meas_results = true;
    }
    if (contains(abbrev, "measresultservingmolist") ||
        contains(abbrev, "measresultservfreq")) {
      ctx.in_serving_mo = true;
    }
    if (contains(abbrev, "measresultneighcells") ||
        contains(abbrev, "measresultlisteutra") ||
        contains(abbrev, "measresultlistnr")) {
      ctx.in_neigh_list = true;
    }
    if (contains(abbrev, "rsindexresults")) {
      ctx.in_rs_index_results = true;
    }
    if (contains(abbrev, "cellresults")) {
      ctx.in_cell_results = true;
    }
    if (contains(abbrev, "mobilitycontrolinfo")) {
      ctx.in_mobility_ctrl = true;
    }
    if (contains(abbrev, "reconfigurationwithsync")) {
      ctx.in_reconfig_with_sync = true;
    }

    inspect_event_node(abbrev, raw_abbrev, finfo, ctx, out);

    // 跳过 measConfig / reportConfig / quantityConfig 内部字段，防止将配置参数误认作实际测量样本
    if (!ctx.in_meas_config) {
      const bool is_lte_pcell_branch =
          ctx.rat == RrcRat::Lte && contains(abbrev, "measresultpcell");
      const bool is_lte_scell_branch =
          ctx.rat == RrcRat::Lte && contains(abbrev, "measresultscell");
      const bool is_nr_serving_cell =
          ctx.rat == RrcRat::Nr && contains(abbrev, "measresultservingcell");
      const bool is_nr_best_neigh =
          ctx.rat == RrcRat::Nr && contains(abbrev, "measresultbestneighcell");
      const bool is_eutra_item =
          abbrev == "lte-rrc.measresulteutra_element" ||
          abbrev == "lte-rrc.measresulteutra";
      const bool is_nr_item =
          abbrev == "nr-rrc.measresultnr_element" ||
          abbrev == "nr-rrc.measresultnr";
      const bool is_cell_list_item =
          parent_is_cell_list && !is_lte_pcell_branch && !is_nr_serving_cell &&
          !is_nr_best_neigh;

      // 判断当前节点是否为测量结果列表（其直接子节点通常对应各个小区对象）
      const bool child_is_cell_list =
          abbrev == "lte-rrc.measresultlisteutra" ||
          abbrev == "lte-rrc.measresultservfreqlist_r10" ||
          abbrev == "lte-rrc.measresultservfreqlist_r13" ||
          abbrev == "nr-rrc.measresultlistnr" ||
          abbrev == "nr-rrc.measresultlisteutra";

      std::unique_ptr<CellMetricsAcc> local_cell;
      if (is_lte_pcell_branch) {
        // LTE PCell 主结果与 v1310 扩展节点（SINR）在树上可能为兄弟节点，统一汇总至 pcell_acc
        out.has_pcell_acc = true;
        out.pcell_acc.rat = RrcRat::Lte;
        out.pcell_acc.is_serving = true;
        ctx.active_cell = &out.pcell_acc;
      } else if (is_lte_scell_branch) {
        local_cell = std::make_unique<CellMetricsAcc>();
        local_cell->rat = RrcRat::Lte;
        local_cell->is_serving = true;
        local_cell->arfcn = ctx.scope_arfcn;
        ctx.active_cell = local_cell.get();
      } else if (is_nr_serving_cell) {
        local_cell = std::make_unique<CellMetricsAcc>();
        local_cell->rat = RrcRat::Nr;
        local_cell->is_serving = true;
        local_cell->arfcn = ctx.scope_arfcn;
        ctx.active_cell = local_cell.get();
      } else if (is_nr_best_neigh) {
        local_cell = std::make_unique<CellMetricsAcc>();
        local_cell->rat = RrcRat::Nr;
        local_cell->is_serving = false;
        local_cell->arfcn = ctx.scope_arfcn;
        ctx.active_cell = local_cell.get();
      } else if (is_eutra_item || is_nr_item ||
                 (is_cell_list_item && ctx.active_cell == nullptr)) {
        local_cell = std::make_unique<CellMetricsAcc>();
        local_cell->rat = ctx.rat;
        local_cell->is_serving = false;
        local_cell->arfcn = ctx.scope_arfcn;
        ctx.active_cell = local_cell.get();
      }

      // 提取整数指标与小区标识（PCI / ARFCN）
      int int_val = 0;
      if (ctx.rat != RrcRat::None && read_finfo_int(finfo, int_val)) {
        CellMetricsAcc *target = ctx.active_cell;
        if (!target && ctx.in_meas_results) {
          const bool likely_serving = ctx.in_serving_mo && !ctx.in_neigh_list;
          target = likely_serving ? &out.fallback_serving_acc : &out.fallback_neigh_acc;
          target->rat = ctx.rat;
          target->is_serving = likely_serving;
          if (!target->arfcn.has_value() && ctx.scope_arfcn.has_value()) {
            target->arfcn = ctx.scope_arfcn;
          }
        }

        if (ctx.rat == RrcRat::Lte) {
          if (is_lte_arfcn_field(abbrev) && int_val >= 0) {
            ctx.scope_arfcn = int_val;
            if (target && !target->arfcn.has_value()) target->arfcn = int_val;
          } else if (target) {
            if (is_lte_pci_field(abbrev) && int_val >= 0) {
              if (!target->pci.has_value()) target->pci = int_val;
            } else if (is_lte_rsrp_field(abbrev)) {
              if (!target->rsrp_index.has_value()) {
                target->rsrp_index = int_val;
                if (target->field_abbrev.empty()) target->field_abbrev = raw_abbrev;
              }
            } else if (is_lte_rsrq_field(abbrev)) {
              if (!target->rsrq_index.has_value()) {
                target->rsrq_index = int_val;
                if (target->field_abbrev.empty()) target->field_abbrev = raw_abbrev;
              }
            } else if (is_lte_sinr_field(abbrev)) {
              if (!target->sinr_index.has_value()) {
                target->sinr_index = int_val;
                if (target->field_abbrev.empty()) target->field_abbrev = raw_abbrev;
              }
            }
          }
        } else if (ctx.rat == RrcRat::Nr) {
          if (is_nr_arfcn_field(abbrev) && int_val >= 0) {
            ctx.scope_arfcn = int_val;
            if (target && !target->arfcn.has_value()) target->arfcn = int_val;
          } else if (target) {
            if (is_nr_pci_field(abbrev) && int_val >= 0) {
              if (!target->pci.has_value()) target->pci = int_val;
            } else if (is_nr_rsrp_field(abbrev)) {
              // cellResults（小区级汇总）优先；rsIndexResults 仅在尚无小区级指标时补充首个值
              if (!ctx.in_rs_index_results || !target->rsrp_index.has_value()) {
                if (ctx.in_cell_results || !target->rsrp_index.has_value()) {
                  target->rsrp_index = int_val;
                  if (target->field_abbrev.empty()) target->field_abbrev = raw_abbrev;
                }
              }
            } else if (is_nr_rsrq_field(abbrev)) {
              if (!ctx.in_rs_index_results || !target->rsrq_index.has_value()) {
                if (ctx.in_cell_results || !target->rsrq_index.has_value()) {
                  target->rsrq_index = int_val;
                  if (target->field_abbrev.empty()) target->field_abbrev = raw_abbrev;
                }
              }
            } else if (is_nr_sinr_field(abbrev)) {
              if (!ctx.in_rs_index_results || !target->sinr_index.has_value()) {
                if (ctx.in_cell_results || !target->sinr_index.has_value()) {
                  target->sinr_index = int_val;
                  if (target->field_abbrev.empty()) target->field_abbrev = raw_abbrev;
                }
              }
            }
          }
        }
      }

      if (child->first_child) {
        walk_rrc_tree(child, ctx, child_is_cell_list, out);
      }

      if (local_cell && local_cell->has_any_metric()) {
        out.samples.push_back(std::move(*local_cell));
      }
    } else {
      // 即使处于配置子树中，仍继续递归以防内嵌 mobilityControlInfo / reconfigurationWithSync
      if (child->first_child) {
        walk_rrc_tree(child, ctx, false, out);
      }
    }
  }
}

void detect_event_from_col_info(const std::string &col_info, RrcRat rat,
                                FrameExtraction &out) {
  if (col_info.empty() || rat == RrcRat::None) return;
  const std::string lower = lowercase_copy(col_info);
  if (out.meas_event_tag.empty()) {
    out.meas_event_tag = detect_event_tag_from_text(lower);
  }
  if (out.event.has_value()) return;

  auto contains_exact_msg = [&](const char *token, const char *complete_token) {
    return contains(lower, token) &&
           (!complete_token || !contains(lower, complete_token));
  };

  RrcEventDraft ev;
  ev.rat = rat;
  ev.field_abbrev = "col_info";
  if (contains_exact_msg("rrcconnectionreconfiguration", "rrcconnectionreconfigurationcomplete") ||
      contains_exact_msg("rrcreconfiguration", "rrcreconfigurationcomplete")) {
    ev.event_type = "RRCReconfiguration";
    assign_event(out, ev);
  } else if (contains_exact_msg("rrcconnectionsetup", "rrcconnectionsetupcomplete") ||
             contains_exact_msg("rrcsetup", "rrcsetupcomplete")) {
    ev.event_type = "RRCSetup";
    assign_event(out, ev);
  } else if (contains_exact_msg("rrcconnectionreestablishment", "rrcconnectionreestablishmentcomplete") ||
             contains_exact_msg("rrcreestablishment", "rrcreestablishmentcomplete")) {
    ev.event_type = "RRCReestablishment";
    assign_event(out, ev);
  } else if (contains(lower, "rrcconnectionrelease") || contains(lower, "rrcrelease")) {
    ev.event_type = "RRCRelease";
    assign_event(out, ev);
  } else if (contains(lower, "measurementreport")) {
    ev.event_type = "MeasurementReport";
    assign_event(out, ev);
  }
}

json sample_to_json(const CellMetricsAcc &sample, int frame_number, double rel_time_sec) {
  json row = {
      {"frameNumber", frame_number},
      {"relTimeSec", rel_time_sec},
      {"rat", rat_wire(sample.rat)},
      {"isServing", sample.is_serving},
      {"pci", sample.pci.has_value() ? json(*sample.pci) : json(nullptr)},
      {"arfcn", sample.arfcn.has_value() ? json(*sample.arfcn) : json(nullptr)},
      {"fieldAbbrev", sample.field_abbrev}
  };
  if (sample.rsrp_index.has_value()) row["rsrpIndex"] = *sample.rsrp_index;
  if (sample.rsrq_index.has_value()) row["rsrqIndex"] = *sample.rsrq_index;
  if (sample.sinr_index.has_value()) row["sinrIndex"] = *sample.sinr_index;
  return row;
}

json event_to_json(const RrcEventDraft &ev, int frame_number, double rel_time_sec,
                   const std::string &summary) {
  json row = {
      {"frameNumber", frame_number},
      {"relTimeSec", rel_time_sec},
      {"rat", rat_wire(ev.rat)},
      {"eventType", ev.event_type},
      {"isHandover", ev.is_handover},
      {"isServing", ev.is_serving},
      {"pci", ev.pci.has_value() ? json(*ev.pci) : json(nullptr)},
      {"arfcn", ev.arfcn.has_value() ? json(*ev.arfcn) : json(nullptr)},
      {"fieldAbbrev", ev.field_abbrev},
      {"summary", summary}
  };
  if (ev.meas_id.has_value()) row["measId"] = *ev.meas_id;
  if (!ev.event_tag.empty()) row["eventTag"] = ev.event_tag;
  if (ev.rsrp_index.has_value()) row["rsrpIndex"] = *ev.rsrp_index;
  if (ev.rsrq_index.has_value()) row["rsrqIndex"] = *ev.rsrq_index;
  if (ev.sinr_index.has_value()) row["sinrIndex"] = *ev.sinr_index;
  return row;
}

}  // namespace

json build_cellular_rrc_metrics(WiresharkSession *session, int max_samples,
                                int max_events,
                                const std::function<bool()> &cancelled) {
  if (!session || !session->wth || !session->epan) {
    return {{"error", "No capture is open."}};
  }

  const int bounded_max_samples = max_samples <= 0 ? 1200 : std::clamp(max_samples, 64, 2000);
  const int bounded_max_events = max_events <= 0 ? 500 : std::clamp(max_events, 32, 1000);

  ScopedDFilter filter(session);
  {
    std::lock_guard<std::mutex> lock(session->dissect_mutex);
    ScopedDfError error;
    dfilter_t *compiled = nullptr;
    if (!dfilter_compile("lte-rrc || nr-rrc", &compiled, &error.value) || !compiled) {
      return {{"error", "Unable to compile RRC display filter."}};
    }
    filter.reset(compiled);
  }

  const std::vector<int> visible_frames = snapshot_visible_frames(session);
  const int64_t capture_start_ns = session->capture_nanos.empty() ? 0 : session->capture_nanos.front();

  int total_rrc_frames = 0;
  bool samples_truncated = false;
  bool events_truncated = false;
  json samples_json = json::array();
  json events_json = json::array();

  for (int frame_idx : visible_frames) {
    if (cancelled()) return {{"cancelled", true}};

    bool matched = false;
    FrameExtraction extraction;
    std::string col_info;
    double rel_time_sec = 0.0;

    {
      std::unique_lock<std::mutex> lock(session->dissect_mutex);
      DissectedFrame frame;
      if (!dissect_frame(session, frame_idx, TRUE, TRUE, filter.get(), frame)) {
        continue;
      }
      if (dfilter_apply_edt(filter.get(), frame.edt)) {
        matched = true;
        const long double delta_ns = frame_idx < static_cast<int>(session->capture_nanos.size())
            ? static_cast<long double>(session->capture_nanos[frame_idx]) - capture_start_ns
            : 0.0L;
        rel_time_sec = static_cast<double>(delta_ns / 1e9L);
        col_info = layanalyzer::projection::column_to_display_utf8(
            safe_col_text(&frame.cinfo, COL_INFO));

        TreeWalkContext root_ctx;
        walk_rrc_tree(frame.edt->tree, root_ctx, false, extraction);
      }
    }
    yield_to_interactive_reads(session);

    if (!matched) continue;
    ++total_rrc_frames;

    if (extraction.has_pcell_acc && extraction.pcell_acc.has_any_metric()) {
      extraction.samples.insert(extraction.samples.begin(), std::move(extraction.pcell_acc));
    }
    if (extraction.fallback_serving_acc.has_any_metric()) {
      extraction.samples.push_back(std::move(extraction.fallback_serving_acc));
    }
    if (extraction.fallback_neigh_acc.has_any_metric()) {
      extraction.samples.push_back(std::move(extraction.fallback_neigh_acc));
    }

    if (extraction.detected_rat == RrcRat::None) {
      const std::string lower_info = lowercase_copy(col_info);
      if (contains(lower_info, "nr-rrc") || contains(lower_info, "nr rrc")) {
        extraction.detected_rat = RrcRat::Nr;
      } else if (contains(lower_info, "lte-rrc") || contains(lower_info, "lte rrc")) {
        extraction.detected_rat = RrcRat::Lte;
      }
    }

    detect_event_from_col_info(col_info, extraction.detected_rat, extraction);

    const int frame_number = frame_idx + 1;
    for (const auto &sample : extraction.samples) {
      if (sample.rat == RrcRat::None || !sample.has_any_metric()) continue;
      if (static_cast<int>(samples_json.size()) >= bounded_max_samples) {
        samples_truncated = true;
        break;
      }
      samples_json.push_back(sample_to_json(sample, frame_number, rel_time_sec));
    }

    if (extraction.event.has_value() && extraction.event->rat != RrcRat::None) {
      RrcEventDraft &ev = *extraction.event;
      if (!ev.meas_id.has_value() && extraction.meas_id.has_value()) {
        ev.meas_id = extraction.meas_id;
      }
      if (ev.event_tag.empty() && !extraction.meas_event_tag.empty()) {
        ev.event_tag = extraction.meas_event_tag;
      }
      if (ev.event_type == "MeasurementReport" && !extraction.samples.empty()) {
        const CellMetricsAcc *ref_sample = nullptr;
        for (const auto &s : extraction.samples) {
          if (s.is_serving && s.has_any_metric()) {
            ref_sample = &s;
            break;
          }
        }
        if (!ref_sample) ref_sample = &extraction.samples.front();
        ev.is_serving = ref_sample->is_serving;
        if (!ev.pci.has_value()) ev.pci = ref_sample->pci;
        if (!ev.arfcn.has_value()) ev.arfcn = ref_sample->arfcn;
        ev.rsrp_index = ref_sample->rsrp_index;
        ev.rsrq_index = ref_sample->rsrq_index;
        ev.sinr_index = ref_sample->sinr_index;
      }
      if (static_cast<int>(events_json.size()) < bounded_max_events) {
        events_json.push_back(event_to_json(ev, frame_number, rel_time_sec, col_info));
      } else {
        events_truncated = true;
      }
    }
  }

  if (cancelled()) return {{"cancelled", true}};

  return {
      {"totalRrcFrames", total_rrc_frames},
      {"samples", std::move(samples_json)},
      {"events", std::move(events_json)},
      {"samplesTruncated", samples_truncated},
      {"eventsTruncated", events_truncated}
  };
}
