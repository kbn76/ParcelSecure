package com.securityapp.scanner

import android.content.ContentUris
import android.content.Context
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import com.securityapp.data.RemoteApiKeys
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class ApkAutoScanObserver(
    context: Context,
    private val scanner: ApkScanner,
    private val remoteHashFeed: RemoteHashFeed,
    private val apiKeys: suspend () -> RemoteApiKeys,
    private val onAlerts: (List<SecurityAlert>) -> Unit,
    private val onError: (Exception) -> Unit = {},
) : ContentObserver(Handler(Looper.getMainLooper())), AutoCloseable {
    private val appContext = context.applicationContext
    private val resolver = appContext.contentResolver
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val queuedIds = ConcurrentHashMap.newKeySet<Long>()
    @Volatile
    private var observingStartedAtSeconds = 0L

    @Volatile
    private var registered = false

    @Volatile
    private var closed = false

    @Synchronized
    fun start() {
        check(!closed) { "Observer has already been closed" }
        if (registered) return
        observingStartedAtSeconds = System.currentTimeMillis() / MILLIS_PER_SECOND
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            resolver.registerContentObserver(MediaStore.Downloads.EXTERNAL_CONTENT_URI, true, this)
        }
        resolver.registerContentObserver(MediaStore.Files.getContentUri(EXTERNAL_VOLUME), true, this)
        registered = true
    }

    override fun onChange(selfChange: Boolean, uri: Uri?) {
        if (closed) return
        val itemId = uri?.lastPathSegment?.toLongOrNull()
        if (itemId != null) {
            val itemUri = uri
            scope.launch { inspectAndQueue(itemUri, itemId) }
        } else {
            scope.launch { queryRecentApks() }
        }
    }

    override fun onChange(selfChange: Boolean, uri: Uri?, flags: Int) = onChange(selfChange, uri)

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        if (registered) resolver.unregisterContentObserver(this)
        registered = false
        scope.cancel()
        queuedIds.clear()
    }

    private suspend fun queryRecentApks() {
        if (closed) return
        val columns = buildList {
            add(MediaStore.MediaColumns._ID)
            add(MediaStore.MediaColumns.DISPLAY_NAME)
            add(MediaStore.MediaColumns.MIME_TYPE)
            add(MediaStore.MediaColumns.DATE_ADDED)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) add(MediaStore.MediaColumns.IS_PENDING)
        }.toTypedArray()
        val selection = "${MediaStore.MediaColumns.DATE_ADDED} >= ? AND " +
            "(${MediaStore.MediaColumns.DISPLAY_NAME} LIKE ? OR ${MediaStore.MediaColumns.MIME_TYPE} = ?)"

        try {
            resolver.query(
                MediaStore.Files.getContentUri(EXTERNAL_VOLUME),
                columns,
                selection,
                arrayOf(
                    (observingStartedAtSeconds - NEW_APK_CLOCK_SKEW_SECONDS).toString(),
                    "%.apk",
                    APK_MIME_TYPE,
                ),
                "${MediaStore.MediaColumns.DATE_ADDED} DESC",
            )?.use { cursor ->
                val idColumn = cursor.getColumnIndex(MediaStore.MediaColumns._ID)
                val pendingColumn = cursor.getColumnIndex(MediaStore.MediaColumns.IS_PENDING)
                if (idColumn < 0) return@use
                while (cursor.moveToNext()) {
                    if (pendingColumn >= 0 && cursor.getInt(pendingColumn) != 0) continue
                    val id = cursor.getLong(idColumn)
                    if (queuedIds.add(id)) {
                        val uri = ContentUris.withAppendedId(MediaStore.Files.getContentUri(EXTERNAL_VOLUME), id)
                        scope.launch { scanItem(uri, id) }
                    }
                }
            }
        } catch (error: Exception) {
            if (error !is CancellationException) onError(error)
        }
    }

    private suspend fun inspectAndQueue(uri: Uri, itemId: Long) {
        if (!queuedIds.add(itemId)) return
        try {
            val projection = buildList {
                add(MediaStore.MediaColumns.DISPLAY_NAME)
                add(MediaStore.MediaColumns.MIME_TYPE)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) add(MediaStore.MediaColumns.IS_PENDING)
            }.toTypedArray()
            val eligible = resolver.query(uri, projection, null, null, null)?.use { cursor ->
                if (!cursor.moveToFirst()) return@use false
                val nameIndex = cursor.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                val mimeIndex = cursor.getColumnIndex(MediaStore.MediaColumns.MIME_TYPE)
                val pendingIndex = cursor.getColumnIndex(MediaStore.MediaColumns.IS_PENDING)
                val name = if (nameIndex >= 0) cursor.getString(nameIndex).orEmpty() else ""
                val mime = if (mimeIndex >= 0) cursor.getString(mimeIndex).orEmpty() else ""
                val pending = pendingIndex >= 0 && cursor.getInt(pendingIndex) != 0
                !pending && isApk(name, mime)
            } ?: false
            if (eligible) scanItem(uri, itemId) else queuedIds.remove(itemId)
        } catch (error: Exception) {
            queuedIds.remove(itemId)
            if (error !is CancellationException) onError(error)
        }
    }

    private suspend fun scanItem(uri: Uri, itemId: Long) {
        val tempFile = File(appContext.cacheDir, "auto-apk-${UUID.randomUUID()}.apk")
        try {
            val input = resolver.openInputStream(uri) ?: return
            input.use { source ->
                FileOutputStream(tempFile).use { output -> source.copyTo(output) }
            }
            val report = scanner.scanApk(tempFile)
            val alerts = report.alerts.toMutableList()
            val digest = report.fileSha256
            val keys = apiKeys()
            if (digest != null && (keys.malwareBazaar.isNotBlank() || keys.virusTotal.isNotBlank())) {
                val remote = remoteHashFeed.lookup(digest, keys)
                if (remote.isKnownThreat) {
                    alerts += SecurityAlert(
                        id = "remote-hash:$digest",
                        title = "Remote threat-feed match",
                        description = remote.summary,
                        riskLevel = RiskLevel.HIGH,
                        timestamp = System.currentTimeMillis(),
                    )
                }
            }
            if (alerts.isNotEmpty()) onAlerts(alerts)
        } catch (error: Exception) {
            if (error !is CancellationException) onError(error)
        } finally {
            tempFile.delete()
            queuedIds.remove(itemId)
        }
    }

    private fun isApk(displayName: String, mimeType: String): Boolean =
        displayName.endsWith(".apk", ignoreCase = true) || mimeType == APK_MIME_TYPE

    private companion object {
        const val EXTERNAL_VOLUME = "external"
        const val APK_MIME_TYPE = "application/vnd.android.package-archive"
        const val MILLIS_PER_SECOND = 1000L
        const val NEW_APK_CLOCK_SKEW_SECONDS = 5L
    }
}