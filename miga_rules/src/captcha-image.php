<?php
declare(strict_types=1);

const CAPTCHA_GLYPHS = [
    '2'=>[14,17,1,2,4,8,31], '3'=>[30,1,1,14,1,1,30], '4'=>[2,6,10,18,31,2,2],
    '6'=>[7,8,16,30,17,17,14], '7'=>[31,1,2,4,8,8,8], '8'=>[14,17,17,14,17,17,14],
    '9'=>[14,17,17,15,1,2,28], 'A'=>[14,17,17,31,17,17,17], 'C'=>[15,16,16,16,16,16,15],
    'D'=>[30,17,17,17,17,17,30], 'E'=>[31,16,16,30,16,16,31], 'F'=>[31,16,16,30,16,16,16],
    'H'=>[17,17,17,31,17,17,17], 'J'=>[7,2,2,2,2,18,12], 'K'=>[17,18,20,24,20,18,17],
    'M'=>[17,27,21,21,17,17,17], 'N'=>[17,25,25,21,19,19,17], 'P'=>[30,17,17,30,16,16,16],
    'R'=>[30,17,17,30,20,18,17], 'T'=>[31,4,4,4,4,4,4], 'U'=>[17,17,17,17,17,17,14],
    'V'=>[17,17,17,17,17,10,4], 'X'=>[17,17,10,4,10,17,17], 'Y'=>[17,17,10,4,4,4,4],
];

function captchaChunk(string $type, string $data): string {
    return pack('N', strlen($data)) . $type . $data . hash('crc32b', $type . $data, true);
}

function captchaPng(string $answer): string {
    $width = 224;
    $height = 68;
    $stride = $width + 1;
    $pixels = str_repeat("\0", $height * $stride);
    for ($i = 0; $i < 6; $i++) {
        $glyph = CAPTCHA_GLYPHS[$answer[$i]];
        $color = chr(random_int(1, 4));
        $left = 9 + 36 * $i + random_int(0, 3);
        $top = random_int(9, 22);
        $tilt = random_int(-18, 18) / 100;
        $slope = random_int(-20, 20) / 100;
        for ($y = 0; $y < 35; $y++) {
            for ($x = 0; $x < 25; $x++) {
                if (!($glyph[intdiv($y, 5)] & (16 >> intdiv($x, 5)))) continue;
                $px = $left + $x + (int)round(($y - 17) * $tilt);
                $py = $top + $y + (int)round(($x - 12) * $slope);
                $pixels[$py * $stride + 1 + $px] = $color;
            }
        }
    }
    for ($i = 0; $i < 5; $i++) {
        $phase = random_int(0, 60) / 10;
        $scale = random_int(14, 35);
        for ($x = 0; $x < $width; $x++) {
            $y = 10 + $i * 12 + (int)round(8 * sin($phase + $x / $scale));
            $pixels[$y * $stride + 1 + $x] = chr(5 + $i % 2);
        }
    }
    for ($i = 0; $i < 450; $i++)
        $pixels[random_int(0, $height - 1) * $stride + random_int(1, $width)] = chr(random_int(5, 7));
    $size = strlen($pixels);
    $data = "\x78\x01\x01" . pack('vv', $size, 65535 - $size) . $pixels . hash('adler32', $pixels, true);
    return "\x89PNG\r\n\x1a\n" . captchaChunk('IHDR', pack('NNCCCCC', $width, $height, 8, 3, 0, 0, 0))
        . captchaChunk('PLTE', hex2bin('edf5ff142f55045c680c467640357a94afceb5cbe16b96bb'))
        . captchaChunk('IDAT', $data) . captchaChunk('IEND', '');
}
