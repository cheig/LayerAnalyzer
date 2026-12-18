package com.example.layanalyzer.model

data class TimeShift(
    val offset: Long = 0, val first: Int = 0, val start: Long = 0,
    val last: Int = 0, val end: Long = 0, val exportShift: Boolean = false
) {
    companion object {
        fun nanos(value: String): Long {
            val match = requireNotNull(Regex("([+-]?\\d+(?:\\.\\d{1,9})?)(ms|s)?").matchEntire(value.trim()))
            return match.groupValues[1].toBigDecimal().movePointRight(if (match.groupValues[2] == "ms") 6 else 9)
                .longValueExact()
        }
    }
}
