// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import java.lang.invoke.MethodType
import java.lang.reflect.Modifier
import org.junit.Assert.assertTrue
import org.junit.Test

class LegacyNativeAbiTest {
    @Test fun oldInstanceNativeMethodsRemainAvailableUnderTheirBinaryName() {
        // Do not initialize the Kotlin object (and thus do not load Android libraries on the host).
        val owner = Class.forName("com.example.layanalyzer.NativeEngine", false, javaClass.classLoader)
        val actual = owner.declaredMethods.filter {
            Modifier.isPublic(it.modifiers) && Modifier.isNative(it.modifiers) && !Modifier.isStatic(it.modifiers)
        }.map { it.name + MethodType.methodType(it.returnType, it.parameterTypes.toList()).toMethodDescriptorString() }.toSet()
        val required = checkNotNull(javaClass.getResource("/compat/native-engine-28afa188.txt"))
            .readText().lineSequence().filter { it.isNotBlank() }.toSet()
        require(required.isNotEmpty())
        val missing = required - actual // Future entry points may coexist with old ones.
        assertTrue("Missing JNI declarations:\n${missing.joinToString("\n")}", missing.isEmpty())
    }
}
