package org.miga.android

import android.content.ContentResolver
import android.graphics.ImageDecoder
import android.net.Uri
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

internal fun readInvitationQrImage(resolver: ContentResolver, uri: Uri): String {
    require(uri.scheme == "content")
    return decodeInvitationQr(ImageDecoder.createSource(resolver, uri))
}

internal fun hasQrImageHeader(input: BufferedInputStream): Boolean {
    input.mark(12)
    val bytes = ByteArray(12)
    var size = 0
    while (size < bytes.size) {
        val count = input.read(bytes, size, bytes.size - size)
        if (count < 0) break
        size += count
    }
    input.reset()
    fun at(index: Int, text: String) = size >= index + text.length &&
        text.indices.all { bytes[index + it] == text[it].code.toByte() }
    return size >= 8 && bytes[0] == 0x89.toByte() && at(1, "PNG\r\n\u001a\n") ||
        size >= 3 && bytes[0] == 0xff.toByte() && bytes[1] == 0xd8.toByte() && bytes[2] == 0xff.toByte() ||
        at(0, "GIF8") || at(0, "BM") || at(0, "RIFF") && at(8, "WEBP")
}

internal fun readInvitationQrImage(input: BufferedInputStream): String {
    val bytes = ByteArrayOutputStream()
    val buffer = ByteArray(32 * 1024)
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        require(bytes.size() + count <= 16 * 1024 * 1024)
        bytes.write(buffer, 0, count)
    }
    return decodeInvitationQr(ImageDecoder.createSource(ByteBuffer.wrap(bytes.toByteArray())))
}

private fun decodeInvitationQr(source: ImageDecoder.Source): String {
    val image = ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
        val size = info.size
        require(size.width > 0 && size.height > 0 && size.width.toLong() * size.height <= 16_000_000)
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val longest = maxOf(size.width, size.height)
        if (longest > 2400) decoder.setTargetSampleSize((longest + 2399) / 2400)
    }
    try {
        val pixels = IntArray(image.width * image.height)
        image.getPixels(pixels, 0, image.width, 0, 0, image.width, image.height)
        val luminance = RGBLuminanceSource(image.width, image.height, pixels)
        return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(luminance)),
            mapOf(DecodeHintType.TRY_HARDER to true)).text
    } finally {
        image.recycle()
    }
}
