# Keep kotlinx.serialization models
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.aegis.android.**$$serializer { *; }
-keepclassmembers class com.aegis.android.** {
    *** Companion;
}
-keepclasseswithmembers class com.aegis.android.** {
    kotlinx.serialization.KSerializer serializer(...);
}
