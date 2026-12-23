package app.sentinelx.agent

import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId

/** Shows findings as a notification. Merely unusual ones are only recorded. */
class Alerts(private val context: Context) {
    private val manager = NotificationManagerCompat.from(context)

    private fun channel() = manager.createNotificationChannel(
        NotificationChannel(CHANNEL, "Security findings", NotificationManager.IMPORTANCE_HIGH),
    )

    /** Whether Android would show one now. */
    fun allowed(): Boolean {
        channel()
        return manager.areNotificationsEnabled() && manager.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
    }

    /** One notification for everything new. False when Android would not show it. */
    @SuppressLint("MissingPermission") // allowed() is false without it.
    fun show(events: List<Event>): Boolean {
        if (!allowed()) return false
        val title = if (events.size == 1) "SENTINEL X found something suspicious" else "SENTINEL X found ${events.size} things to look at"
        val text = events.take(3).joinToString("\n") { it.title } + if (events.size > 3) "\nand ${events.size - 3} more" else ""
        val open = PendingIntent.getActivity(
            context, 0, Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP), PendingIntent.FLAG_IMMUTABLE,
        )
        manager.notify(
            1,
            NotificationCompat.Builder(context, CHANNEL).setSmallIcon(R.drawable.ic_shield).setContentTitle(title).setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text)).setContentIntent(open).setAutoCancel(true)
                // On a locked screen Android then shows only that there is something.
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setPriority(NotificationCompat.PRIORITY_HIGH).build(),
        )
        return true
    }

    private companion object {
        const val CHANNEL = "findings"
    }
}

/** Checks this phone and raises alerts. Works the same with, without or far from a backend. */
class Guard(
    private val history: History,
    private val read: () -> Snapshot,
    private val alert: (List<Event>) -> Boolean,
    private val now: () -> Long = System::currentTimeMillis,
) {
    constructor(context: Context) : this(History.of(context), PhoneReader(context)::read, Alerts(context)::show)

    /** Blocking: call it from a background thread. */
    fun check(): Snapshot = synchronized(LOCK) {
        val at = now()
        val phone = read()
        val today: LocalDate = Instant.ofEpochMilli(at).atZone(ZoneId.systemDefault()).toLocalDate()
        history.record(phone, at) { known -> Rules.judge(phone, known, today) }
        val news = history.toAlert()
        // An alert that could not be shown is tried again at the next check.
        if (news.isNotEmpty() && alert(news)) history.alerted(news, at)
        phone
    }

    private companion object {
        /** The screen and the background work must not check at the same time. */
        val LOCK = Any()
    }
}
