package com.example.layanalyzer.capture.cellular

internal data class CellularMessageType(val key: String, val name: String, val group: String)

internal object CellularMessageTypes {
    private data class RrcChoice(val bits: Int, val outerChoice: Boolean, val types: Map<Int, CellularMessageType>)

    // Top-level unaligned PER CHOICEs from 36.331, 38.331 and 25.331, checked against Wireshark 4.0.10.
    private val rrcChoices = mapOf(
        "lte" to mapOf(
            "ul.ccch" to rrc(1, 0 to "RRC Connection Reestablishment Request", 1 to "RRC Connection Request"),
            "dl.ccch" to rrc(2, 0 to "RRC Connection Reestablishment", 1 to "RRC Connection Reestablishment Reject",
                2 to "RRC Connection Reject", 3 to "RRC Connection Setup"),
            "ul.dcch" to rrc(4, 0 to "CSFB Parameters Request CDMA2000", 1 to "Measurement Report",
                2 to "RRC Connection Reconfiguration Complete", 3 to "RRC Connection Reestablishment Complete",
                4 to "RRC Connection Setup Complete", 5 to "Security Mode Complete", 6 to "Security Mode Failure",
                7 to "UE Capability Information", 8 to "UL Handover Preparation Transfer", 9 to "UL Information Transfer",
                10 to "Counter Check Response", 11 to "UE Information Response (r9)", 12 to "Proximity Indication (r9)",
                13 to "RN Reconfiguration Complete (r10)", 14 to "MBMS Counting Response (r10)",
                15 to "Inter-Frequency RSTD Measurement Indication (r10)"),
            "dl.dcch" to rrc(4, 0 to "CSFB Parameters Response CDMA2000", 1 to "DL Information Transfer",
                2 to "Handover From EUTRA Preparation Request", 3 to "Mobility From EUTRA Command",
                4 to "RRC Connection Reconfiguration", 5 to "RRC Connection Release", 6 to "Security Mode Command",
                7 to "UE Capability Enquiry", 8 to "Counter Check", 9 to "UE Information Request (r9)",
                10 to "Logged Measurement Configuration (r10)", 11 to "RN Reconfiguration (r10)",
                12 to "RRC Connection Resume (r13)", 13 to "DL Dedicated Message Segment (r16)"),
            "bcch.dl.sch" to rrc(1, 0 to "System Information", 1 to "System Information Block Type 1"),
            "pcch" to rrc(0, 0 to "Paging")
        ),
        "nr" to mapOf(
            "ul.ccch" to rrc(2, 0 to "RRC Setup Request", 1 to "RRC Resume Request", 2 to "RRC Reestablishment Request",
                3 to "RRC System Info Request"),
            "ul.ccch1" to rrc(2, 0 to "RRC Resume Request 1"),
            "dl.ccch" to rrc(2, 0 to "RRC Reject", 1 to "RRC Setup"),
            "ul.dcch" to rrc(4, 0 to "Measurement Report", 1 to "RRC Reconfiguration Complete", 2 to "RRC Setup Complete",
                3 to "RRC Reestablishment Complete", 4 to "RRC Resume Complete", 5 to "Security Mode Complete",
                6 to "Security Mode Failure", 7 to "UL Information Transfer", 8 to "Location Measurement Indication",
                9 to "UE Capability Information", 10 to "Counter Check Response", 11 to "UE Assistance Information",
                12 to "Failure Information", 13 to "UL Information Transfer MRDC", 14 to "SCG Failure Information",
                15 to "SCG Failure Information EUTRA"),
            "dl.dcch" to rrc(4, 0 to "RRC Reconfiguration", 1 to "RRC Resume", 2 to "RRC Release",
                3 to "RRC Reestablishment", 4 to "Security Mode Command", 5 to "DL Information Transfer",
                6 to "UE Capability Enquiry", 7 to "Counter Check", 8 to "Mobility From NR Command",
                9 to "DL Dedicated Message Segment (r16)", 10 to "UE Information Request (r16)",
                11 to "DL Information Transfer MRDC (r16)", 12 to "Logged Measurement Configuration (r16)"),
            "bcch.dl.sch" to rrc(1, 0 to "System Information", 1 to "System Information Block Type 1"),
            "pcch" to rrc(1, 0 to "Paging")
        ),
        "umts" to mapOf(
            "ul.ccch" to rrcDirect(2, 0 to "Cell Update", 1 to "RRC Connection Request", 2 to "URA Update"),
            "dl.ccch" to rrcDirect(3, 0 to "Cell Update Confirm", 1 to "RRC Connection Reject",
                2 to "RRC Connection Release", 3 to "RRC Connection Setup", 4 to "URA Update Confirm"),
            "ul.dcch" to rrcDirect(5, 0 to "Active Set Update Complete", 1 to "Active Set Update Failure",
                4 to "Handover To UTRAN Complete", 5 to "Initial Direct Transfer", 6 to "Handover From UTRAN Failure",
                7 to "Measurement Control Failure", 8 to "Measurement Report", 9 to "Physical Channel Reconfiguration Complete",
                11 to "Radio Bearer Reconfiguration Complete", 13 to "Radio Bearer Release Complete",
                15 to "Radio Bearer Setup Complete", 17 to "RRC Connection Release Complete", 18 to "RRC Connection Setup Complete",
                20 to "Security Mode Complete", 21 to "Security Mode Failure", 26 to "UE Capability Information",
                27 to "Uplink Direct Transfer"),
            "dl.dcch" to rrcDirect(5, 0 to "Active Set Update", 3 to "Cell Update Confirm", 5 to "Downlink Direct Transfer",
                6 to "Handover From UTRAN Command GSM", 7 to "Handover From UTRAN Command CDMA2000", 8 to "Measurement Control",
                9 to "Paging Type 2", 10 to "Physical Channel Reconfiguration", 12 to "Radio Bearer Reconfiguration",
                13 to "Radio Bearer Release", 14 to "Radio Bearer Setup", 15 to "RRC Connection Release",
                16 to "Security Mode Command", 18 to "Transport Channel Reconfiguration", 20 to "UE Capability Enquiry",
                28 to "Handover From UTRAN Command EUTRA", 30 to "Logging Measurement Configuration"),
            "pcch" to rrcDirect(1, 0 to "Paging Type 1")
        )
    )

    private fun rrc(bits: Int, vararg types: Pair<Int, String>) = RrcChoice(bits, true, rrcTypes(types))
    private fun rrcDirect(bits: Int, vararg types: Pair<Int, String>) = RrcChoice(bits, false, rrcTypes(types))
    private fun rrcTypes(types: Array<out Pair<Int, String>>) = types.associate { (number, name) ->
        val key = name.lowercase().replace(Regex("[^a-z0-9]+"), "_").trim('_')
        val group = when {
            "reconfiguration" in key -> "reconfiguration"
            "measurement" in key || "rstd" in key -> "measurement"
            key.startsWith("paging") -> "paging"
            "handover" in key || "mobility" in key || key.startsWith("active_set") -> "mobility"
            "capability" in key -> "capability"
            "security" in key || "counter_check" in key -> "security"
            "system_info" in key -> "broadcast"
            "transfer" in key -> "transport"
            "connection" in key || key.startsWith("rrc_") || "update" in key -> "connection"
            else -> "other"
        }
        number to CellularMessageType("choice_${number}", name, group)
    }

    fun knownRrcTypes() = sequence {
        rrcChoices.forEach { (rat, channels) -> channels.forEach { (channel, choice) ->
            choice.types.values.forEach { yield(Triple(rat, channel, it)) }
        } }
        rrcChoices.keys.forEach { yield(Triple(it, "bcch.bch", CellularMessageType("mib", "MIB", "broadcast"))) }
    }

    fun rrc(rat: String, channel: String?, record: FullLogRecord, entry: CellularParsedEntry): CellularMessageType? {
        val choice = rrcChoices[rat]?.get(channel ?: return null) ?: return null
        val pdu = entry.pdus.firstOrNull() ?: return null
        val firstByte = if (pdu.reassembled != null) pdu.reassembled.bytes.firstOrNull() else
            pdu.range.takeIf { it.capturedLength > 0 }?.let { record.callbackBytes[it.offset] }
        val first = firstByte?.toInt()?.and(255) ?: return null
        if (choice.outerChoice && first >= 0x80) return null
        val width = choice.bits + if (choice.outerChoice) 1 else 0
        val index = (first ushr (8 - width)) and ((1 shl choice.bits) - 1)
        return choice.types[index]
    }

    // 24.301 and 24.501 message-type octets; 24.008 and 44.018 use their own protocol discriminators.
    private val nas = mapOf(
        "lte.emm" to typeMap("41:Attach Request|42:Attach Accept|43:Attach Complete|44:Attach Reject|45:Detach Request|46:Detach Accept|48:Tracking Area Update Request|49:Tracking Area Update Accept|4a:Tracking Area Update Complete|4b:Tracking Area Update Reject|4c:Extended Service Request|4d:Control Plane Service Request|4e:Service Reject|4f:Service Accept|50:GUTI Reallocation Command|51:GUTI Reallocation Complete|52:Authentication Request|53:Authentication Response|54:Authentication Reject|55:Identity Request|56:Identity Response|5c:Authentication Failure|5d:Security Mode Command|5e:Security Mode Complete|5f:Security Mode Reject|60:EMM Status|61:EMM Information|62:Downlink NAS Transport|63:Uplink NAS Transport|64:CS Service Notification|68:Downlink Generic NAS Transport|69:Uplink Generic NAS Transport"),
        "lte.esm" to typeMap("c1:Activate Default EPS Bearer Context Request|c2:Activate Default EPS Bearer Context Accept|c3:Activate Default EPS Bearer Context Reject|c5:Activate Dedicated EPS Bearer Context Request|c6:Activate Dedicated EPS Bearer Context Accept|c7:Activate Dedicated EPS Bearer Context Reject|c9:Modify EPS Bearer Context Request|ca:Modify EPS Bearer Context Accept|cb:Modify EPS Bearer Context Reject|cd:Deactivate EPS Bearer Context Request|ce:Deactivate EPS Bearer Context Accept|d0:PDN Connectivity Request|d1:PDN Connectivity Reject|d2:PDN Disconnect Request|d3:PDN Disconnect Reject|d4:Bearer Resource Allocation Request|d5:Bearer Resource Allocation Reject|d6:Bearer Resource Modification Request|d7:Bearer Resource Modification Reject|d9:ESM Information Request|da:ESM Information Response|db:Notification|dc:ESM Dummy Message|e8:ESM Status|e9:Remote UE Report|ea:Remote UE Report Response"),
        "nr.mm" to typeMap("41:Registration Request|42:Registration Accept|43:Registration Complete|44:Registration Reject|45:Deregistration Request (UE Originating)|46:Deregistration Accept (UE Originating)|47:Deregistration Request (UE Terminated)|48:Deregistration Accept (UE Terminated)|4c:Service Request|4d:Service Reject|4e:Service Accept|4f:Control Plane Service Request|50:Network Slice-Specific Authentication Command|51:Network Slice-Specific Authentication Complete|52:Network Slice-Specific Authentication Result|54:Configuration Update Command|55:Configuration Update Complete|56:Authentication Request|57:Authentication Response|58:Authentication Reject|59:Authentication Failure|5a:Authentication Result|5b:Identity Request|5c:Identity Response|5d:Security Mode Command|5e:Security Mode Complete|5f:Security Mode Reject|64:5GMM Status|65:Notification|66:Notification Response|67:UL NAS Transport|68:DL NAS Transport"),
        "nr.sm" to typeMap("c1:PDU Session Establishment Request|c2:PDU Session Establishment Accept|c3:PDU Session Establishment Reject|c5:PDU Session Authentication Command|c6:PDU Session Authentication Complete|c7:PDU Session Authentication Result|c9:PDU Session Modification Request|ca:PDU Session Modification Reject|cb:PDU Session Modification Command|cc:PDU Session Modification Complete|cd:PDU Session Modification Command Reject|d1:PDU Session Release Request|d2:PDU Session Release Reject|d3:PDU Session Release Command|d4:PDU Session Release Complete|d6:5GSM Status"),
        "cc" to typeMap("01:Alerting|02:Call Proceeding|03:Progress|04:CC Establishment|05:Setup|06:CC Establishment Confirmed|07:Connect|08:Call Confirmed|09:Start CC|0b:Recall|0e:Emergency Setup|0f:Connect Acknowledge|10:User Information|13:Modify Reject|17:Modify|18:Hold|19:Hold Acknowledge|1a:Hold Reject|1c:Retrieve|1d:Retrieve Acknowledge|1e:Retrieve Reject|1f:Modify Complete|25:Disconnect|2a:Release Complete|2d:Release|31:Stop DTMF|32:Stop DTMF Acknowledge|34:Status Enquiry|35:Start DTMF|36:Start DTMF Acknowledge|37:Start DTMF Reject|39:Congestion Control|3a:Facility|3d:Status|3e:Notify"),
        "mm" to typeMap("01:IMSI Detach Indication|02:Location Updating Accept|04:Location Updating Reject|08:Location Updating Request|11:Authentication Reject|12:Authentication Request|14:Authentication Response|18:Identity Request|19:Identity Response|1a:TMSI Reallocation Command|1b:TMSI Reallocation Complete|1c:Authentication Failure|21:CM Service Accept|22:CM Service Reject|23:CM Service Abort|24:CM Service Request|25:CM Service Prompt|28:CM Reestablishment Request|29:Abort|30:MM Null|31:MM Status|32:MM Information"),
        "gmm" to typeMap("01:Attach Request|02:Attach Accept|03:Attach Complete|04:Attach Reject|05:Detach Request|06:Detach Accept|08:Routing Area Update Request|09:Routing Area Update Accept|0a:Routing Area Update Complete|0b:Routing Area Update Reject|0c:Service Request|0d:Service Accept|0e:Service Reject|10:P-TMSI Reallocation Command|11:P-TMSI Reallocation Complete|12:Authentication and Ciphering Request|13:Authentication and Ciphering Response|14:Authentication and Ciphering Reject|15:Identity Request|16:Identity Response|1c:Authentication and Ciphering Failure|20:GMM Status|21:GMM Information"),
        "sm" to typeMap("41:Activate PDP Context Request|42:Activate PDP Context Accept|43:Activate PDP Context Reject|44:Request PDP Context Activation|45:Request PDP Context Activation Reject|46:Deactivate PDP Context Request|47:Deactivate PDP Context Accept|48:Modify PDP Context Request (Network to MS)|49:Modify PDP Context Accept (MS to Network)|4a:Modify PDP Context Request (MS to Network)|4b:Modify PDP Context Accept (Network to MS)|4c:Modify PDP Context Reject|4d:Activate Secondary PDP Context Request|4e:Activate Secondary PDP Context Accept|4f:Activate Secondary PDP Context Reject|55:SM Status|56:Activate MBMS Context Request|57:Activate MBMS Context Accept|58:Activate MBMS Context Reject|59:Request MBMS Context Activation|5a:Request MBMS Context Activation Reject|5b:Request Secondary PDP Context Activation|5c:Request Secondary PDP Context Activation Reject|5d:Notification"),
        "sms" to typeMap("01:CP-DATA|04:CP-ACK|10:CP-ERROR"),
        "ss" to typeMap("2a:Release Complete|3a:Facility|3b:Register"),
        "rr" to typeMap("00:System Information Type 13|02:System Information Type 2bis|03:System Information Type 2ter|05:System Information Type 5bis|06:System Information Type 5ter|07:System Information Type 2quater|0d:Channel Release|18:System Information Type 8|19:System Information Type 1|1a:System Information Type 2|1b:System Information Type 3|1c:System Information Type 4|1d:System Information Type 5|1e:System Information Type 6|1f:System Information Type 7|21:Paging Request Type 1|22:Paging Request Type 2|24:Paging Request Type 3|27:Paging Response|29:Assignment Complete|2e:Assignment Command|35:Ciphering Mode Command|32:Ciphering Mode Complete|39:Immediate Assignment Extended|3a:Immediate Assignment Reject|3f:Immediate Assignment")
    )

    private fun typeMap(values: String) = values.split('|').associate { it.substringBefore(':') to it.substringAfter(':') }

    fun dtap(rat: String, family: String, type: String): CellularMessageType? {
        val modern = rat == "lte" || rat == "nr"
        val familyLabel = if (rat == "nr") "5G${family.uppercase()}" else family.uppercase()
        val service = rat == "lte" && family == "emm" && type == "service_request"
        val name = if (service) "Service Request" else nas[if (modern) "$rat.$family" else family]?.get(type) ?: return null
        val group = when {
            "Authentication" in name || "Identity" in name -> "authentication"
            "Security" in name || "Ciphering" in name -> "security"
            "Registration" in name || "Deregistration" in name || "Attach" in name || "Detach" in name -> "registration"
            "Updating" in name || "Area Update" in name || "Reallocation" in name -> "mobility"
            "Transport" in name -> "transport"
            "Service" in name -> "service"
            "Bearer" in name || "PDN" in name -> "bearer"
            "PDU Session" in name || "Context" in name -> "session"
            name.startsWith("Paging") -> "paging"
            name.startsWith("System Information") -> "broadcast"
            family == "cc" -> "call"
            family == "rr" -> "connection"
            else -> "other"
        }
        return CellularMessageType(type, name, "$familyLabel.$group")
    }

    fun knownNasTypes() = sequence {
        for ((rat, family) in listOf("lte" to "emm", "lte" to "esm", "nr" to "mm", "nr" to "sm")) {
            nas.getValue("$rat.$family").keys.forEach { type -> dtap(rat, family, type)?.let { yield(rat to it) } }
        }
        dtap("lte", "emm", "service_request")?.let { yield("lte" to it) }
    }

    private val sipMethods = setOf("REGISTER", "INVITE", "ACK", "BYE", "CANCEL", "UPDATE", "MESSAGE", "PRACK",
        "OPTIONS", "INFO", "SUBSCRIBE", "NOTIFY", "REFER", "PUBLISH")

    fun sip(record: FullLogRecord, entry: CellularParsedEntry): CellularMessageType? {
        val range = entry.pdus.firstOrNull { it.encapsulation?.dissector == "sip" }?.range ?: return null
        val raw = record.callbackBytes
        val start = range.offset
        val end = minOf(start + range.capturedLength, start + 24)
        val space = (start until end).firstOrNull { raw[it] == 32.toByte() } ?: return null
        val token = raw.decodeToString(start, space)
        if (token == "SIP/2.0" && end - space >= 4) {
            val status = raw.decodeToString(space + 1, space + 4).toIntOrNull()?.takeIf { it in 100..699 } ?: return null
            return CellularMessageType(status.toString(), "SIP $status", "response_${status / 100}xx")
        }
        return if (token in sipMethods) sipMethod(token) else CellularMessageType("other_method", "Other SIP Method", "request")
    }

    fun knownSipMethods() = sipMethods.map(::sipMethod)

    private fun sipMethod(method: String) = CellularMessageType(method.lowercase(), method, "request")
}
