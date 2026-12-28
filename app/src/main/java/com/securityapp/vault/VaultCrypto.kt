package com.securityapp.vault

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import com.securityapp.data.VaultItemMeta
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.UUID
import java.util.Properties
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class VaultCrypto(context: Context) {
    private val appContext = context.applicationContext
    private val contentResolver = appContext.contentResolver

    @Throws(IOException::class, GeneralSecurityException::class)
    fun encrypt(uri: Uri): VaultItemMeta {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT) {
            "Vault encryption accepts permitted content URIs only"
        }

        val metadata = readSourceMetadata(uri)
        val id = UUID.randomUUID().toString()
        val directory = vaultDirectory()
        val encryptedFile = File(directory, "$id.$VAULT_EXTENSION")
        val temporaryFile = File(directory, ".$id.tmp")
        var completed = false

        try {
            val input = contentResolver.openInputStream(uri)
                ?: throw FileNotFoundException("Media provider could not open the selected item")
            val plainSize = input.use { encryptToFile(it, temporaryFile) }
            if (!temporaryFile.renameTo(encryptedFile)) {
                throw IOException("Could not finalize encrypted vault item")
            }
            val item = VaultItemMeta(
                id = id,
                originalName = metadata.displayName,
                mimeType = metadata.mimeType,
                sizeBytes = plainSize,
                encryptedAt = System.currentTimeMillis(),
            )
            writeMetadata(item)
            completed = true
            return item
        } finally {
            if (!completed) {
                temporaryFile.delete()
                encryptedFile.delete()
            }
        }
    }

    fun listVaultItems(): List<VaultItemMeta> {
        val directory = vaultDirectory()
        return directory.listFiles { file -> file.isFile && file.extension == VAULT_EXTENSION }
            .orEmpty()
            .mapNotNull { encryptedFile ->
                val id = encryptedFile.nameWithoutExtension
                if (!ITEM_ID_PATTERN.matches(id)) return@mapNotNull null
                readMetadata(File(directory, "$id.$METADATA_EXTENSION")) ?: VaultItemMeta(
                    id = id,
                    originalName = id,
                    mimeType = DEFAULT_MIME_TYPE,
                    sizeBytes = (encryptedFile.length() - FILE_HEADER_LENGTH - GCM_TAG_LENGTH_BYTES)
                        .coerceAtLeast(0L),
                    encryptedAt = encryptedFile.lastModified(),
                )
            }
            .sortedByDescending(VaultItemMeta::encryptedAt)
    }

    @Throws(IOException::class, GeneralSecurityException::class)
    fun restoreToVault(item: VaultItemMeta): File {
        require(ITEM_ID_PATTERN.matches(item.id)) { "Invalid vault item identifier" }

        val directory = File(vaultDirectory(), RESTORED_DIRECTORY_NAME)
        if (!directory.exists() && !directory.mkdirs()) {
            throw IOException("Could not create the restored-items directory")
        }

        val safeName = sanitizeFileName(item.originalName).ifBlank { DEFAULT_RESTORED_NAME }
        val destination = File(directory, "${item.id}_$safeName")
        val temporaryFile = File(directory, ".${item.id}.tmp")
        val encryptedFile = File(vaultDirectory(), "${item.id}.$VAULT_EXTENSION")
        var completed = false

        try {
            if (!encryptedFile.isFile) throw FileNotFoundException("Encrypted vault item not found")
            decryptToFile(encryptedFile, temporaryFile)
            if (!temporaryFile.renameTo(destination)) {
                throw IOException("Could not finalize restored vault item")
            }
            completed = true
            return destination
        } finally {
            if (!completed) temporaryFile.delete()
        }
    }

    private fun readSourceMetadata(uri: Uri): SourceMetadata {
        var displayName: String? = null
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0) displayName = cursor.getString(nameIndex)
            }
        }

        return SourceMetadata(
            displayName = displayName?.takeIf(String::isNotBlank)
                ?: "media-${System.currentTimeMillis()}",
            mimeType = contentResolver.getType(uri) ?: DEFAULT_MIME_TYPE,
        )
    }

    private fun encryptToFile(input: InputStream, outputFile: File): Long {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        try {
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        } catch (error: KeyPermanentlyInvalidatedException) {
            throw VaultKeyInvalidatedException(error)
        }

        val iv = cipher.iv ?: throw GeneralSecurityException("Keystore did not provide a GCM IV")
        if (iv.size != GCM_IV_LENGTH) throw GeneralSecurityException("Unexpected GCM IV length")

        val header = ByteArray(FILE_HEADER_LENGTH)
        MAGIC.copyInto(header)
        iv.copyInto(header, MAGIC.size)
        cipher.updateAAD(header)

        var totalBytes = 0L
        FileOutputStream(outputFile).use { output ->
            output.write(header)
            val buffer = ByteArray(COPY_BUFFER_SIZE)
            while (true) {
                val bytesRead = input.read(buffer)
                if (bytesRead < 0) break
                totalBytes += bytesRead
                cipher.update(buffer, 0, bytesRead)?.let(output::write)
            }
            cipher.doFinal().takeIf { it.isNotEmpty() }?.let(output::write)
            output.fd.sync()
        }
        return totalBytes
    }

    private fun decryptToFile(encryptedFile: File, outputFile: File) {
        FileInputStream(encryptedFile).use { input ->
            val header = ByteArray(FILE_HEADER_LENGTH)
            readFully(input, header)
            if (!header.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
                throw IOException("Unrecognized or corrupt vault file")
            }

            val iv = header.copyOfRange(MAGIC.size, FILE_HEADER_LENGTH)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            try {
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    getOrCreateKey(),
                    GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv),
                )
            } catch (error: KeyPermanentlyInvalidatedException) {
                throw VaultKeyInvalidatedException(error)
            }
            cipher.updateAAD(header)

            FileOutputStream(outputFile).use { output ->
                val buffer = ByteArray(COPY_BUFFER_SIZE)
                while (true) {
                    val bytesRead = input.read(buffer)
                    if (bytesRead < 0) break
                    cipher.update(buffer, 0, bytesRead)?.let(output::write)
                }
                try {
                    cipher.doFinal().takeIf { it.isNotEmpty() }?.let(output::write)
                } catch (error: KeyPermanentlyInvalidatedException) {
                    throw VaultKeyInvalidatedException(error)
                } catch (error: GeneralSecurityException) {
                    throw IOException("Vault item authentication failed", error)
                }
                output.fd.sync()
            }
        }
    }

    private fun getOrCreateKey(): SecretKey {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val storedKey = keyStore.getKey(KEY_ALIAS, null)
            if (storedKey is SecretKey) return storedKey

            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            keyGenerator.init(
                KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(AES_KEY_SIZE_BITS)
                    .setRandomizedEncryptionRequired(true)
                    .build(),
            )
            return keyGenerator.generateKey()
        } catch (error: KeyPermanentlyInvalidatedException) {
            throw VaultKeyInvalidatedException(error)
        }
    }

    private fun vaultDirectory(): File {
        val directory = File(appContext.filesDir, VAULT_DIRECTORY_NAME)
        if (!directory.exists() && !directory.mkdirs()) {
            throw IOException("Could not create the app-managed vault directory")
        }
        return directory
    }

    private fun writeMetadata(item: VaultItemMeta) {
        val directory = vaultDirectory()
        val metadataFile = File(directory, "${item.id}.$METADATA_EXTENSION")
        val temporaryFile = File(directory, ".${item.id}.$METADATA_EXTENSION.tmp")
        val properties = Properties().apply {
            setProperty("originalName", item.originalName)
            setProperty("mimeType", item.mimeType)
            setProperty("sizeBytes", item.sizeBytes.toString())
            setProperty("encryptedAt", item.encryptedAt.toString())
        }
        try {
            FileOutputStream(temporaryFile).use { output ->
                properties.store(output, null)
                output.fd.sync()
            }
            if (!temporaryFile.renameTo(metadataFile)) {
                throw IOException("Could not save vault item metadata")
            }
        } finally {
            temporaryFile.delete()
        }
    }

    private fun readMetadata(metadataFile: File): VaultItemMeta? {
        if (!metadataFile.isFile) return null
        return runCatching {
            val properties = Properties().apply { metadataFile.inputStream().use(::load) }
            VaultItemMeta(
                id = metadataFile.nameWithoutExtension,
                originalName = properties.getProperty("originalName") ?: return null,
                mimeType = properties.getProperty("mimeType") ?: DEFAULT_MIME_TYPE,
                sizeBytes = properties.getProperty("sizeBytes")?.toLongOrNull() ?: return null,
                encryptedAt = properties.getProperty("encryptedAt")?.toLongOrNull() ?: return null,
            )
        }.getOrNull()
    }

    private fun readFully(input: InputStream, destination: ByteArray) {
        var offset = 0
        while (offset < destination.size) {
            val bytesRead = input.read(destination, offset, destination.size - offset)
            if (bytesRead < 0) throw IOException("Vault file is truncated")
            offset += bytesRead
        }
    }

    private fun sanitizeFileName(fileName: String): String = fileName
        .substringAfterLast('/')
        .substringAfterLast('\\')
        .filterNot(Char::isISOControl)
        .take(MAX_FILE_NAME_LENGTH)

    private data class SourceMetadata(
        val displayName: String,
        val mimeType: String,
    )

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "com.securityapp.vault.aes-gcm"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val VAULT_DIRECTORY_NAME = "vault"
        private const val RESTORED_DIRECTORY_NAME = "restored"
        private const val VAULT_EXTENSION = "psv"
        private const val METADATA_EXTENSION = "meta"
        private const val DEFAULT_MIME_TYPE = "application/octet-stream"
        private const val DEFAULT_RESTORED_NAME = "restored-media"
        private const val AES_KEY_SIZE_BITS = 256
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_LENGTH_BITS = 128
        private const val GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8
        private const val FILE_HEADER_LENGTH = 20
        private const val COPY_BUFFER_SIZE = 64 * 1024
        private const val MAX_FILE_NAME_LENGTH = 120
        private val MAGIC = "PSVAULT1".toByteArray(Charsets.US_ASCII)
        private val ITEM_ID_PATTERN = Regex("[0-9a-fA-F-]{36}")
    }
}

class VaultKeyInvalidatedException(cause: Throwable) :
    GeneralSecurityException("The vault encryption key was invalidated and the vault cannot be unlocked", cause)