"""Offline display strings. Safety labels are always generated locally."""

from .fixes import PURGE

# Columns: check, verified, undo, restore file, irreversible, photo, why,
# ok, warning, critical, unknown, untested, quarantine, permanent, start, disable, enable.
MESSAGES = {
    "ru": "Проверка завершена|Исправление проверено|Восстановить прежнее значение|Вернуть из карантина|Без отката|Уточнить причину. Скройте пароли и документы.|Проверить причину проблемы|В норме|Требует внимания|Критично|Нет данных|Не проверен|Карантин на 7 дней|Удалить навсегда|Запустить|Отключить|Включить",
    "en": "Check complete|Fix verified|Restore previous value|Restore from quarantine|No rollback|Check the cause. Hide passwords and documents.|Investigate the symptom|OK|Check this|Critical|Unavailable|Untested|Quarantine for 7 days|Delete permanently|Start|Disable|Enable",
    "uk": "Перевірку завершено|Зміну перевірено|Відновити попереднє значення|Повернути з карантину|Без відкату|Для діагностики. Сховайте паролі й документи.|Перевірити причину проблеми|Норма|Потребує уваги|Критично|Немає даних|Не перевірено|Карантин на 7 днів|Видалити назавжди|Запустити|Вимкнути|Увімкнути",
    "de": "Prüfung beendet|Änderung geprüft|Alten Wert wiederherstellen|Aus Quarantäne wiederherstellen|Nicht umkehrbar|Zur Diagnose. Passwörter und Dokumente verdecken.|Ursache prüfen|OK|Bitte prüfen|Kritisch|Keine Daten|Ungeprüft|7 Tage Quarantäne|Dauerhaft löschen|Starten|Deaktivieren|Aktivieren",
    "fr": "Vérification terminée|Correction vérifiée|Rétablir la valeur|Restaurer depuis la quarantaine|Irréversible|Pour le diagnostic. Masquez mots de passe et documents.|Vérifier la cause|Normal|À vérifier|Critique|Indisponible|Non testé|Quarantaine de 7 jours|Supprimer définitivement|Démarrer|Désactiver|Activer",
    "es": "Revisión terminada|Corrección verificada|Restaurar el valor anterior|Restaurar de la cuarentena|Irreversible|Para el diagnóstico. Oculte contraseñas y documentos.|Comprobar la causa|Normal|Revisar|Crítico|Sin datos|Sin probar|Cuarentena de 7 días|Eliminar definitivamente|Iniciar|Desactivar|Activar",
    "pt": "Verificação concluída|Correção verificada|Restaurar valor anterior|Restaurar da quarentena|Sem reversão|Para o diagnóstico. Oculte senhas e documentos.|Verificar a causa|Normal|Verificar|Crítico|Sem dados|Não testado|Quarentena de 7 dias|Excluir permanentemente|Iniciar|Desativar|Ativar",
    "he": "הבדיקה הסתיימה|התיקון אומת|שחזור הערך הקודם|שחזור מהסגר|ללא שחזור|לצורך אבחון. הסתירו סיסמאות ומסמכים.|בדיקת הסיבה|תקין|דורש בדיקה|קריטי|אין נתונים|לא נבדק|הסגר לשבעה ימים|מחיקה לצמיתות|הפעלה|השבתה|הפעלה",
    "ar": "اكتمل الفحص|تم التحقق من الإصلاح|استعادة القيمة السابقة|استعادة من العزل|لا يمكن التراجع|للتشخيص. أخف كلمات المرور والمستندات.|فحص السبب|سليم|يحتاج إلى فحص|حرج|لا توجد بيانات|غير مختبر|عزل لمدة ٧ أيام|حذف نهائي|بدء|تعطيل|تفعيل",
    "zh": "检查完成|修复已验证|恢复原值|从隔离区恢复|不可撤销|用于诊断。请遮住密码和文档。|检查原因|正常|需要关注|严重|无数据|未经测试|隔离七天|永久删除|启动|关闭|开启",
}
AREAS = "version boot drivers services disk smart space memory temperature load usb gpu wifi network bluetooth audio updates battery power startup display quarantine screen ports label led".split()
NAMES = {
    "ru": "Версия|Загрузка|Драйверы|Службы|Диски|SMART|Место|Память|Температура|Нагрузка|USB|Графика|Wi-Fi|Сеть|Bluetooth|Звук|Обновления|Батарея|Питание|Автозагрузка|Экран|Карантин|Экран|Порты|Наклейка|Индикаторы",
    "uk": "Версія|Завантаження|Драйвери|Служби|Диски|SMART|Місце|Пам’ять|Температура|Навантаження|USB|Графіка|Wi-Fi|Мережа|Bluetooth|Звук|Оновлення|Батарея|Живлення|Автозапуск|Екран|Карантин|Екран|Порти|Наліпка|Індикатори",
    "de": "Version|Systemstart|Treiber|Dienste|Laufwerke|SMART|Speicherplatz|RAM|Temperatur|Auslastung|USB|Grafik|WLAN|Netzwerk|Bluetooth|Ton|Updates|Akku|Energie|Autostart|Anzeige|Quarantäne|Bildschirm|Anschlüsse|Etikett|LED",
    "fr": "Version|Démarrage|Pilotes|Services|Disques|SMART|Espace|Mémoire|Température|Charge|USB|Graphismes|Wi-Fi|Réseau|Bluetooth|Son|Mises à jour|Batterie|Alimentation|Démarrage|Affichage|Quarantaine|Écran|Ports|Étiquette|Voyants",
    "es": "Versión|Arranque|Controladores|Servicios|Discos|SMART|Espacio|Memoria|Temperatura|Carga|USB|Gráficos|Wi-Fi|Red|Bluetooth|Sonido|Actualizaciones|Batería|Energía|Inicio|Pantalla|Cuarentena|Pantalla|Puertos|Etiqueta|Indicadores",
    "pt": "Versão|Inicialização|Drivers|Serviços|Discos|SMART|Espaço|Memória|Temperatura|Carga|USB|Gráficos|Wi-Fi|Rede|Bluetooth|Som|Atualizações|Bateria|Energia|Inicialização|Tela|Quarentena|Tela|Portas|Etiqueta|Luzes",
    "ar": "الإصدار|الإقلاع|التعريفات|الخدمات|الأقراص|SMART|المساحة|الذاكرة|الحرارة|الحمل|USB|الرسومات|Wi-Fi|الشبكة|Bluetooth|الصوت|التحديثات|البطارية|الطاقة|بدء التشغيل|العرض|العزل|الشاشة|المنافذ|الملصق|المؤشرات",
    "he": "גרסה|אתחול|מנהלי התקנים|שירותים|דיסקים|SMART|שטח|זיכרון|טמפרטורה|עומס|USB|גרפיקה|Wi-Fi|רשת|Bluetooth|שמע|עדכונים|סוללה|חשמל|הפעלה|תצוגה|הסגר|מסך|יציאות|מדבקה|נוריות",
    "zh": "版本|启动|驱动程序|服务|磁盘|SMART|空间|内存|温度|负载|USB|图形|Wi-Fi|网络|Bluetooth|声音|更新|电池|电源|开机启动|显示|隔离区|屏幕|端口|标签|指示灯",
}


class Text:
    def __init__(self, lang):
        self.lang = lang.split("-")[0]
        if self.lang == "iw":
            self.lang = "he"
        self.words = MESSAGES.get(self.lang, MESSAGES["en"]).split("|")
        self.names = (
            dict(zip(AREAS, NAMES.get(self.lang, "").split("|")))
            if self.lang in NAMES
            else {}
        )

    def area(self, a):
        return self.names.get(a, a.capitalize())

    def report(self, r):
        r["title"] = self.area(r["area"])
        r["text"] = (
            r["title"]
            + " · "
            + self.words[7 + ("ok", "warn", "bad", "unknown").index(r["status"])]
        )

    def title(self, k, f):
        if self.lang == "ru":
            return f.title
        if self.lang == "en":
            return f.en
        action = (
            13
            if k == PURGE
            else 12
            if not f.read
            else 14
            if f.en.startswith("Start")
            else 15
            if f.en.startswith("Disable")
            else 16
        )
        label = k.split("_", 1)[1]
        if isinstance(f.read, list):
            label = f.read[-1]
        return self.words[action] + " · " + label + (" → " + f.value if f.value else "")
