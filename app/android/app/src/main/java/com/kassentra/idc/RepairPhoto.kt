package com.kassentra.idc

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import androidx.core.content.FileProvider
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Photos of a case: the system camera (ACTION_IMAGE_CAPTURE, no CAMERA permission) or the gallery picker.
 * The picture is scaled and compressed to at most 8 MB before the preview; nothing is sent without the owner.
 */
object RepairPhoto {
    class TooBig : Exception("photo is larger than 8 MB")

    class Draft(val name: String, val bytes: ByteArray, val bitmap: Bitmap) {
        val base64: String get() = Base64.getEncoder().encodeToString(bytes)
    }

    private fun dir(context: Context) = File(context.cacheDir, "repair_photos").apply { mkdirs() }

    fun newCameraFile(context: Context): File = File(dir(context), "photo_" + System.currentTimeMillis() + ".jpg")

    fun uri(context: Context, file: File): Uri =
        FileProvider.getUriForFile(context, context.packageName + ".files", file)

    suspend fun prepare(context: Context, uri: Uri, name: String = "photo.jpg"): Draft = withContext(Dispatchers.IO) {
        var bitmap = decode(context, uri) ?: throw IllegalStateException("cannot read the picture")
        var quality = 86
        var bytes = compress(bitmap, quality)
        while (bytes.size > RepairRules.MAX_PHOTO_BYTES && quality > 40) {
            quality -= 12
            bytes = compress(bitmap, quality)
        }
        var edge = RepairRules.MAX_PHOTO_EDGE
        while (bytes.size > RepairRules.MAX_PHOTO_BYTES && edge > 480) {
            edge = maxOf(480, edge * 3 / 4)
            val (w, h) = RepairRules.scaledSize(bitmap.width, bitmap.height, edge)
            if (w <= 0 || h <= 0 || (w >= bitmap.width && h >= bitmap.height)) break
            val smaller = Bitmap.createScaledBitmap(bitmap, w, h, true)
            if (smaller !== bitmap) bitmap.recycle()
            bitmap = smaller
            quality = 80
            bytes = compress(bitmap, quality)
        }
        if (!RepairRules.photoFits(bytes.size)) throw TooBig()
        Draft(name.takeIf { it.isNotBlank() } ?: "photo.jpg", bytes, bitmap)
    }

    private fun decode(context: Context, uri: Uri): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val (targetW, targetH) = RepairRules.scaledSize(bounds.outWidth, bounds.outHeight)
        var sample = 1
        while (bounds.outWidth / (sample * 2) >= targetW && bounds.outHeight / (sample * 2) >= targetH) sample *= 2
        val options = BitmapFactory.Options().apply { inSampleSize = sample }
        var bitmap = context.contentResolver.openInputStream(uri)
            ?.use { BitmapFactory.decodeStream(it, null, options) } ?: return null
        val orientation = runCatching {
            context.contentResolver.openInputStream(uri)?.use {
                ExifInterface(it).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
            }
        }.getOrNull() ?: ExifInterface.ORIENTATION_NORMAL
        bitmap = rotate(bitmap, orientation)
        if (bitmap.width > RepairRules.MAX_PHOTO_EDGE || bitmap.height > RepairRules.MAX_PHOTO_EDGE) {
            val (w, h) = RepairRules.scaledSize(bitmap.width, bitmap.height)
            val scaled = Bitmap.createScaledBitmap(bitmap, w, h, true)
            if (scaled !== bitmap) bitmap.recycle()
            bitmap = scaled
        }
        return bitmap
    }

    private fun rotate(source: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.postScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.postScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> { matrix.postRotate(90f); matrix.postScale(-1f, 1f) }
            ExifInterface.ORIENTATION_TRANSVERSE -> { matrix.postRotate(270f); matrix.postScale(-1f, 1f) }
            else -> return source
        }
        val out = Bitmap.createBitmap(source, 0, 0, source.width, source.height, matrix, true)
        if (out !== source) source.recycle()
        return out
    }

    private fun compress(bitmap: Bitmap, quality: Int): ByteArray {
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)
        return out.toByteArray()
    }
}
