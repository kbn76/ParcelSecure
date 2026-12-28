package com.securityapp.vault

import android.content.ContentUris
import android.content.Context
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import com.securityapp.data.SecurityMode
import com.securityapp.data.VaultItemMeta
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

class MediaAutoEncryptObserver(
    context: Context,
    private val securityMode: () -> SecurityMode,
    private val vaultCrypto: VaultCrypto,
    private val onEncrypted: (VaultItemMeta) -> Unit = {},
    private val onError: (Exception) -> Unit = {},
) : ContentObserver(Handler(Looper.getMainLooper())), AutoCloseable {
    private val appContext = context.applicationContext
    private val contentResolver = appContext.contentResolver
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "ParcelSecure-MediaEncrypt").apply { isDaemon = true }
    }
    private val queuedUris = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    private var registered = false

    @Volatile
    private var closed = false

    @Volatile
    private var observingStartedAtSeconds = 0L

    @Synchronized
    fun start() {
        check(!closed) { "Observer has already been closed" }
        if (registered) return
        observingStartedAtSeconds = System.currentTimeMillis() / MILLIS_PER_SECOND
        contentResolver.registerContentObserver(
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            true,
            this,
        )
        registered = true
    }

    override fun onChange(selfChange: Boolean, uri: Uri?) {
        handleChange(uri)
    }

    override fun onChange(selfChange: Boolean, uri: Uri?, flags: Int) {
        handleChange(uri)
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        if (registered) {
            contentResolver.unregisterContentObserver(this)
            registered = false
        }
        worker.shutdownNow()
        queuedUris.clear()
    }

    private fun handleChange(uri: Uri?) {
        if (closed || !isArmed() || uri?.authority != MEDIA_AUTHORITY) return
        val mediaId = uri.lastPathSegment?.toLongOrNull()
        if (mediaId == null) {
            try {
                worker.execute(::enqueueRecentItems)
            } catch (_: RejectedExecutionException) {
                return
            }
            return
        }
        enqueueMediaId(mediaId)
    }

    private fun enqueueRecentItems() {
        if (closed || !isArmed()) return
        val columns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.MediaColumns.DATE_ADDED,
                MediaStore.MediaColumns.IS_PENDING,
            )
        } else {
            arrayOf(MediaStore.Images.Media._ID, MediaStore.MediaColumns.DATE_ADDED)
        }
        val selection = "${MediaStore.MediaColumns.DATE_ADDED} >= ?"

        try {
            contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                columns,
                selection,
                arrayOf((observingStartedAtSeconds - NEW_MEDIA_CLOCK_SKEW_SECONDS).toString()),
                "${MediaStore.MediaColumns.DATE_ADDED} DESC",
            )?.use { cursor ->
                val idIndex = cursor.getColumnIndex(MediaStore.Images.Media._ID)
                val pendingIndex = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    cursor.getColumnIndex(MediaStore.MediaColumns.IS_PENDING)
                } else {
                    -1
                }
                if (idIndex < 0) return@use
                while (cursor.moveToNext()) {
                    if (pendingIndex >= 0 && cursor.getInt(pendingIndex) != 0) continue
                    enqueueMediaId(cursor.getLong(idIndex))
                }
            }
        } catch (error: Exception) {
            onError(error)
        }
    }

    private fun enqueueMediaId(mediaId: Long) {
        if (closed || !isArmed()) return
        val mediaUri = ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, mediaId)
        val uriKey = mediaUri.toString()
        if (!queuedUris.add(uriKey)) return

        try {
            worker.execute {
                var encrypted = false
                try {
                    if (!closed && isArmed() && isNewlyAddedPermittedMedia(mediaUri)) {
                        // ContentResolver honors the granted MediaStore URI permission and scoped storage.
                        // No shared-storage paths or other apps' Android/data directories are accessed.
                        val item = vaultCrypto.encrypt(mediaUri)
                        encrypted = true
                        onEncrypted(item)
                    }
                } catch (error: Exception) {
                    onError(error)
                } finally {
                    if (!encrypted) queuedUris.remove(uriKey)
                }
            }
        } catch (_: RejectedExecutionException) {
            queuedUris.remove(uriKey)
        }
    }

    private fun isNewlyAddedPermittedMedia(uri: Uri): Boolean {
        val projection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            arrayOf(MediaStore.MediaColumns.DATE_ADDED, MediaStore.MediaColumns.IS_PENDING)
        } else {
            arrayOf(MediaStore.MediaColumns.DATE_ADDED)
        }

        return contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) return@use false
            val dateAddedIndex = cursor.getColumnIndex(MediaStore.MediaColumns.DATE_ADDED)
            if (dateAddedIndex < 0) return@use false
            val dateAdded = cursor.getLong(dateAddedIndex)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val pendingIndex = cursor.getColumnIndex(MediaStore.MediaColumns.IS_PENDING)
                if (pendingIndex >= 0 && cursor.getInt(pendingIndex) != 0) return@use false
            }
            dateAdded >= observingStartedAtSeconds - NEW_MEDIA_CLOCK_SKEW_SECONDS
        } ?: false
    }

    private fun isArmed(): Boolean = try {
        securityMode() == SecurityMode.ARMED
    } catch (_: Exception) {
        false
    }

    private companion object {
        const val MEDIA_AUTHORITY = "media"
        const val MILLIS_PER_SECOND = 1000L
        const val NEW_MEDIA_CLOCK_SKEW_SECONDS = 5L
    }
}