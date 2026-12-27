package dev.unrat.engine.android;

import java.util.HashMap;
import java.util.Map;

/** What Android permissions allow, in plain words, and how unusual they are for a game. */
public final class Permissions {
    private Permissions() {}

    /** {@code level} is "sensitive" (a game has no ordinary need for it), "notable" or "ordinary". */
    public record Info(String title, String level) {}

    private static final Map<String, Info> KNOWN = new HashMap<>();

    static {
        String table = """
                READ_SMS|Read text messages|sensitive
                RECEIVE_SMS|Read incoming text messages|sensitive
                SEND_SMS|Send text messages, which can cost money|sensitive
                RECEIVE_MMS|Read incoming picture messages|sensitive
                READ_CONTACTS|Read your contacts|sensitive
                WRITE_CONTACTS|Change your contacts|sensitive
                READ_CALL_LOG|Read your call history|sensitive
                WRITE_CALL_LOG|Change your call history|sensitive
                PROCESS_OUTGOING_CALLS|See and redirect calls you make|sensitive
                CALL_PHONE|Make phone calls|sensitive
                ANSWER_PHONE_CALLS|Answer phone calls|sensitive
                READ_PHONE_NUMBERS|Read your phone number|sensitive
                READ_CALENDAR|Read your calendar|sensitive
                WRITE_CALENDAR|Change your calendar|sensitive
                ACCESS_FINE_LOCATION|Know your exact location|sensitive
                ACCESS_COARSE_LOCATION|Know your approximate location|notable
                ACCESS_BACKGROUND_LOCATION|Know your location while you are not using it|sensitive
                BIND_ACCESSIBILITY_SERVICE|Read and control the whole screen as an accessibility service|sensitive
                BIND_NOTIFICATION_LISTENER_SERVICE|Read all notifications, including login codes|sensitive
                BIND_DEVICE_ADMIN|Act as a device administrator, which can make it hard to remove|sensitive
                SYSTEM_ALERT_WINDOW|Draw over other apps, which can fake their screens|sensitive
                REQUEST_INSTALL_PACKAGES|Ask to install other apps|sensitive
                INSTALL_PACKAGES|Install apps without asking (system apps only)|sensitive
                REQUEST_DELETE_PACKAGES|Ask to remove other apps|sensitive
                DELETE_PACKAGES|Remove apps without asking (system apps only)|sensitive
                WRITE_SETTINGS|Change system settings|sensitive
                WRITE_SECURE_SETTINGS|Change protected system settings|sensitive
                PACKAGE_USAGE_STATS|See which apps you use|sensitive
                QUERY_ALL_PACKAGES|See every installed app|notable
                READ_LOGS|Read the logs of other apps|sensitive
                MANAGE_EXTERNAL_STORAGE|Read and change all files on the device|sensitive
                READ_EXTERNAL_STORAGE|Read shared files|notable
                WRITE_EXTERNAL_STORAGE|Change shared files|notable
                READ_MEDIA_IMAGES|Read your photos|notable
                READ_MEDIA_VIDEO|Read your videos|notable
                READ_MEDIA_AUDIO|Read your audio files|notable
                CAMERA|Use the camera|notable
                RECORD_AUDIO|Use the microphone. Voice chat needs this|notable
                CAPTURE_AUDIO_OUTPUT|Record the sound of other apps (system apps only)|sensitive
                FOREGROUND_SERVICE_MEDIA_PROJECTION|Record the screen while it is open|notable
                RECEIVE_BOOT_COMPLETED|Start by itself when the device starts|notable
                DISABLE_KEYGUARD|Turn off the lock screen|sensitive
                REORDER_TASKS|Bring itself to the front|notable
                KILL_BACKGROUND_PROCESSES|Close other apps|notable
                GET_ACCOUNTS|List the accounts on the device|sensitive
                AUTHENTICATE_ACCOUNTS|Act as an account manager|sensitive
                USE_CREDENTIALS|Use the login tokens of accounts|sensitive
                READ_PHONE_STATE|Read phone details such as the network and call status|notable
                REQUEST_IGNORE_BATTERY_OPTIMIZATIONS|Ask to keep running in the background|notable
                SCHEDULE_EXACT_ALARM|Wake up at set times|ordinary
                BODY_SENSORS|Read body sensors such as heart rate|notable
                ACTIVITY_RECOGNITION|Know when you walk or move|notable
                NEARBY_WIFI_DEVICES|Find nearby Wi-Fi devices|notable
                BLUETOOTH_SCAN|Find nearby Bluetooth devices|notable
                BLUETOOTH_CONNECT|Connect to paired Bluetooth devices|ordinary
                BLUETOOTH|Use Bluetooth|ordinary
                BLUETOOTH_ADMIN|Find and pair Bluetooth devices|ordinary
                CHANGE_WIFI_STATE|Change Wi-Fi connections|notable
                ACCESS_WIFI_STATE|See Wi-Fi status|ordinary
                ACCESS_NETWORK_STATE|See whether the device is online|ordinary
                INTERNET|Use the internet|ordinary
                WAKE_LOCK|Keep the device awake|ordinary
                VIBRATE|Use vibration|ordinary
                FOREGROUND_SERVICE|Keep a visible service running|ordinary
                POST_NOTIFICATIONS|Show notifications|ordinary
                MODIFY_AUDIO_SETTINGS|Change sound settings|ordinary
                NFC|Use NFC|ordinary
                USE_BIOMETRIC|Ask for a fingerprint or face check|ordinary
                """;
        for (String line : table.split("\n")) {
            String[] p = line.split("\\|");
            KNOWN.put("android.permission." + p[0], new Info(p[1], p[2]));
        }
        KNOWN.put("com.android.vending.BILLING", new Info("Offer purchases through Google Play", "ordinary"));
        KNOWN.put("com.google.android.c2dm.permission.RECEIVE", new Info("Receive push messages", "ordinary"));
        KNOWN.put("com.google.android.gms.permission.AD_ID", new Info("Read the advertising ID", "ordinary"));
        KNOWN.put("com.oculus.permission.HAND_TRACKING", new Info("Track your hands", "ordinary"));
        KNOWN.put("com.oculus.permission.BODY_TRACKING", new Info("Track your body movements", "notable"));
        KNOWN.put("com.oculus.permission.FACE_TRACKING", new Info("Track your facial expressions", "notable"));
        KNOWN.put("com.oculus.permission.EYE_TRACKING", new Info("Track where you look", "notable"));
        KNOWN.put("com.oculus.permission.USE_SCENE", new Info("Read the map of your room", "notable"));
        KNOWN.put("com.oculus.permission.USE_ANCHOR_API", new Info("Place objects in your room", "ordinary"));
        KNOWN.put("horizonos.permission.HEADSET_CAMERA", new Info("Use the headset's cameras", "notable"));
        KNOWN.put("horizonos.permission.USE_SCENE", new Info("Read the map of your room", "notable"));
    }

    public static Info of(String name) {
        Info known = KNOWN.get(name);
        if (known != null) return known;
        return new Info(name.startsWith("android.permission.") ? "Android permission without a description here" : "Defined by another app or by the maker of the device", "other");
    }
}
