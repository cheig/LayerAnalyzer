// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#pragma once
#include <jni.h>

namespace layanalyzer::detail {
jstring suggest_fields(JNIEnv*, jstring, jint, jboolean);
jstring get_field_meta(JNIEnv* env, jstring abbreviation);
jstring get_native_build_id(JNIEnv* env);
}
