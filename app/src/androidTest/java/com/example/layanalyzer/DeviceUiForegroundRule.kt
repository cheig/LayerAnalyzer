package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import java.io.FileInputStream
import org.junit.rules.ExternalResource

/** Opt-in shell launch before ActivityScenario on OEMs that block background test activities. */
class DeviceUiForegroundRule : ExternalResource() {
    override fun before() {
        if (InstrumentationRegistry.getArguments().getString("deviceUiForeground") != "true") return
        val runner = InstrumentationRegistry.getInstrumentation()
        val component = "${runner.targetContext.packageName}/androidx.activity.ComponentActivity"
        runner.uiAutomation.executeShellCommand("am start -W -n $component").use { descriptor ->
            val output = FileInputStream(descriptor.fileDescriptor).bufferedReader().readText()
            check("Error:" !in output && "Exception" !in output) { output }
        }
    }
}
