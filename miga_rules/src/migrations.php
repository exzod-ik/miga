<?php
declare(strict_types=1);

return [
    7 => static function (PDO $db): callable {
        $row = sql($db,'SELECT * FROM miga_settings WHERE id=1')->fetch(PDO::FETCH_ASSOC);
        $added = [];
        $rollback = static function () use ($db,&$added): void {
            foreach (array_reverse($added) as $name) sql($db,"ALTER TABLE miga_settings DROP COLUMN $name");
        };
        try {
            foreach (['windows_release','android_release'] as $name) {
                if (array_key_exists($name,$row)) continue;
                sql($db,"ALTER TABLE miga_settings ADD COLUMN $name MEDIUMTEXT NULL");
                $added[] = $name;
            }
        } catch (Throwable $error) {
            $rollback();
            throw $error;
        }
        return $rollback;
    }
];
