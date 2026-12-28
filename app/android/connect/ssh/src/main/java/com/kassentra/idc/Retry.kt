package com.kassentra.idc

internal fun retryDelayMs(attempt: Int) = minOf(120_000L, 2_000L shl attempt.coerceIn(0, 6))
