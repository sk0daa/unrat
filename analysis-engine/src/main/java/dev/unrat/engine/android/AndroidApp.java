package dev.unrat.engine.android;

import dev.unrat.engine.android.BinaryXml.Attribute;
import dev.unrat.engine.android.BinaryXml.Element;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.metadata.MetadataReader.Metadata;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** What the manifest of an Android package declares. The system enforces it, so it says what the app may do. */
public final class AndroidApp {
    public record Permission(String name, String title, String level) {}

    /** {@code starts} says what makes Android run the component without the user opening the app, or is null. */
    public record Component(String type, String name, boolean exported, boolean enabled, String permission, List<String> actions, String starts) {}

    /** Path of the package inside the opened file, or "" when it is that file. */
    public final String archive;
    public String packageName;
    public String label;
    public String version;
    public String versionCode;
    public Integer minSdk;
    public Integer targetSdk;
    /** Set for the parts of a split package, which hold no app of their own. */
    public String split;
    public boolean debuggable;
    public boolean cleartext;
    public String application;
    public final List<Permission> permissions = new ArrayList<>();
    public final List<Component> components = new ArrayList<>();
    public final List<String> features = new ArrayList<>();
    public final Map<String, String> meta = new LinkedHashMap<>();
    public final Set<String> categories = new LinkedHashSet<>();
    public ApkSignature.Result signature;

    private static final Map<String, String> STARTS = Map.ofEntries(
            Map.entry("android.intent.action.BOOT_COMPLETED", "The device starts"), Map.entry("android.intent.action.LOCKED_BOOT_COMPLETED", "The device starts"),
            Map.entry("android.intent.action.QUICKBOOT_POWERON", "The device starts"), Map.entry("android.intent.action.USER_PRESENT", "The device is unlocked"),
            Map.entry("android.intent.action.ACTION_POWER_CONNECTED", "The charger is connected"), Map.entry("android.net.conn.CONNECTIVITY_CHANGE", "The network changes"),
            Map.entry("android.intent.action.PACKAGE_ADDED", "An app is installed"), Map.entry("android.intent.action.PACKAGE_REMOVED", "An app is removed"),
            Map.entry("android.provider.Telephony.SMS_RECEIVED", "A text message arrives"), Map.entry("android.provider.Telephony.SMS_DELIVER", "A text message arrives"),
            Map.entry("android.intent.action.NEW_OUTGOING_CALL", "A call is made"), Map.entry("android.intent.action.PHONE_STATE", "A call comes in"),
            Map.entry("android.app.action.DEVICE_ADMIN_ENABLED", "It becomes a device administrator"),
            Map.entry("android.accessibilityservice.AccessibilityService", "It is turned on as an accessibility service"),
            Map.entry("android.service.notification.NotificationListenerService", "It is allowed to read notifications"));

    private AndroidApp(String archive) {
        this.archive = archive;
    }

    public static AndroidApp read(String archive, Element root, ResourceTable table) {
        AndroidApp a = new AndroidApp(archive);
        a.packageName = root.get("package");
        a.split = root.get("split");
        a.version = text(root.attribute("versionName"), table);
        a.versionCode = root.get("versionCode");
        for (Element sdk : root.all("uses-sdk")) {
            a.minSdk = number(sdk.get("minSdkVersion"));
            a.targetSdk = number(sdk.get("targetSdkVersion"));
        }
        Set<String> seen = new LinkedHashSet<>();
        for (Element e : root.children) {
            if (e.name.equals("uses-permission") || e.name.equals("uses-permission-sdk-23")) {
                String name = e.get("name");
                if (name != null) seen.add(name);
            } else if (e.name.equals("uses-feature") && e.get("name") != null) {
                a.features.add(e.get("name") + (e.is("required", true) ? "" : " (optional)"));
            }
        }
        for (Element app : root.all("application")) {
            a.label = text(app.attribute("label"), table);
            a.debuggable = app.is("debuggable", false);
            a.cleartext = app.is("usesCleartextTraffic", a.targetSdk != null && a.targetSdk < 28);
            a.application = a.type(app.get("name"));
            for (Element e : app.children) a.child(e, table, seen);
        }
        for (String p : seen) {
            Permissions.Info i = Permissions.of(p);
            a.permissions.add(new Permission(p, i.title(), i.level()));
        }
        List<String> order = List.of("sensitive", "notable", "other", "ordinary");
        a.permissions.sort(java.util.Comparator.comparingInt((Permission p) -> order.indexOf(p.level())).thenComparing(Permission::name));
        if (a.label == null) a.label = a.packageName;
        return a;
    }

    private void child(Element e, ResourceTable table, Set<String> wanted) {
        if (e.name.equals("meta-data") && e.get("name") != null) {
            String value = text(e.attribute(e.get("value") != null ? "value" : "resource"), table);
            meta.put(e.get("name"), value == null ? "" : value);
            return;
        }
        if (!List.of("activity", "activity-alias", "service", "receiver", "provider").contains(e.name)) return;
        Set<String> actions = new LinkedHashSet<>();
        String starts = null;
        for (Element filter : e.all("intent-filter")) {
            for (Element x : filter.all("action")) {
                if (x.get("name") == null) continue;
                actions.add(x.get("name"));
                if (starts == null) starts = STARTS.get(x.get("name"));
            }
            for (Element x : filter.all("category")) if (x.get("name") != null) categories.add(x.get("name"));
        }
        // These permissions guard a service, and declaring one is how an app offers itself for the role.
        String guard = e.get("permission");
        if (guard != null && Permissions.of(guard).level().equals("sensitive") && guard.contains(".BIND_")) wanted.add(guard);
        String name = e.name.equals("activity-alias") && e.get("targetActivity") != null ? e.get("targetActivity") : e.get("name");
        components.add(new Component(e.name.equals("activity-alias") ? "activity" : e.name, type(name), e.is("exported", !actions.isEmpty()),
                e.is("enabled", true), guard, List.copyOf(actions), starts));
    }

    /** Adds what every kind of file is described by, so that the title, history and comparison work the same way. */
    public void describe(Metadata m) {
        m.loaders.add("android");
        MetadataReader.Mod mod = new MetadataReader.Mod();
        mod.loader = "android";
        mod.file = "AndroidManifest.xml";
        mod.id = packageName;
        mod.name = label;
        mod.version = version;
        m.mods.add(mod);
        if (application != null) entry(m, "Application (runs first)", application);
        for (Component c : components) {
            if (c.name == null || !c.enabled) continue;
            String key = c.type.equals("activity") && c.actions.contains("android.intent.action.MAIN") ? "main screen"
                    : c.starts != null ? c.type + ": " + c.starts.toLowerCase(java.util.Locale.ROOT)
                    : c.type.equals("provider") ? "provider (runs early)" : c.type.equals("activity") ? "screen" : c.type;
            entry(m, key, c.name);
        }
    }

    private static void entry(Metadata m, String key, String name) {
        if (m.entrypoints.size() < 2000) m.entrypoints.add(new MetadataReader.Entrypoint("AndroidManifest.xml", key, name, null, null));
    }

    private String type(String name) {
        if (name == null || name.isEmpty()) return null;
        if (name.startsWith(".")) return packageName + name;
        return name.indexOf('.') < 0 && packageName != null ? packageName + "." + name : name;
    }

    private static String text(Attribute a, ResourceTable table) {
        if (a == null) return null;
        if (a.reference() && table != null) {
            String s = table.text(a.raw());
            if (s != null) return ArchiveReader.printable(s);
        }
        return a.value();
    }

    private static Integer number(String s) {
        try {
            return s == null ? null : Integer.valueOf(s);
        } catch (NumberFormatException ex) {
            return null;
        }
    }
}
