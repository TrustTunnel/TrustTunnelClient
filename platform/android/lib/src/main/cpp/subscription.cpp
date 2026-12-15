#include <jni.h>
#include <string_view>

#include "common/logger.h"
#include "common/utils.h"
#include "jni_utils.h"
#include "trusttunnel_subscription.h"

static ag::Logger g_logger{"SUBSCRIPTION"};

/// Log the failure to `action` a subscription, throw it to Java as a `SubscriptionException`, and free `error`.
static void throw_subscription_exception(JNIEnv *env, std::string_view action, SubscriptionFfiError *error) {
    errlog(g_logger, "Failed to {} a subscription: {}: {}", action, trusttunnel_subscription_error_code(error),
            trusttunnel_subscription_error_message(error));

    LocalRef<jclass> clazz{env, env->FindClass("com/adguard/trusttunnel/SubscriptionException")};
    jmethodID ctor =
            clazz ? env->GetMethodID(clazz.get(), "<init>", "(Ljava/lang/String;Ljava/lang/String;)V") : nullptr;
    if (ctor != nullptr) {
        LocalRef<jstring> code = jni_safe_new_string_utf(env, trusttunnel_subscription_error_code(error));
        LocalRef<jstring> message = jni_safe_new_string_utf(env, trusttunnel_subscription_error_message(error));
        LocalRef<jthrowable> exception{
                env, static_cast<jthrowable>(env->NewObject(clazz.get(), ctor, code.get(), message.get()))};
        if (exception) {
            env->Throw(exception.get());
        }
    }
    trusttunnel_subscription_error_free(error);
}

extern "C" JNIEXPORT jstring JNICALL Java_com_adguard_trusttunnel_Subscription_fetchAndApply(
        JNIEnv *env, jclass /*clazz*/, jstring endpoint_toml) {
    // A null endpoint is passed through: the FFI reports it like any other invalid input.
    const char *toml = nullptr;
    if (endpoint_toml != nullptr) {
        toml = env->GetStringUTFChars(endpoint_toml, nullptr);
        if (toml == nullptr) {
            // An OutOfMemoryError is pending, so no further JNI calls are allowed.
            return nullptr;
        }
    }
    ag::utils::ScopeExit release_toml{[&] {
        if (toml != nullptr) {
            env->ReleaseStringUTFChars(endpoint_toml, toml);
        }
    }};

    SubscriptionFfiError *error = nullptr;
    char *json = trusttunnel_subscription_fetch_for_endpoint(toml, &error);
    if (json == nullptr) {
        throw_subscription_exception(env, "fetch", error);
        return nullptr;
    }

    char *updated = trusttunnel_subscription_apply_endpoint(toml, json, &error);
    trusttunnel_subscription_string_free(json);
    if (updated == nullptr) {
        throw_subscription_exception(env, "apply", error);
        return nullptr;
    }

    // Rust produces standard UTF-8 while JNI expects modified UTF-8.
    LocalRef<jstring> result = jni_safe_new_string_utf(env, updated);
    trusttunnel_subscription_string_free(updated);
    return result.release();
}
