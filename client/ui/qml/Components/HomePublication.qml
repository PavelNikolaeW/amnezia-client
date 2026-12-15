import QtQuick
import QtQuick.Layouts
import QtQuick.Dialogs

import "../Controls2"
import "../Controls2/TextTypes"

ColumnLayout {
    id: root

    required property var info
    property bool editing: false
    property bool confirming: false
    property url routes
    property url installer
    spacing: 12

    function showForm() {
        const s = info.settings
        failover.checked = s.failover !== false
        manageKill.checked = s.killSwitch !== undefined
        kill.checked = s.killSwitch !== false
        manageAuto.checked = s.autoConnect !== undefined
        autoConnect.checked = !!s.autoConnect
        manageDns.checked = !!s.dns
        amneziaDns.checked = !s.dns || s.dns.amnezia
        primary.textField.text = s.dns ? s.dns.primary : "1.1.1.1"
        secondary.textField.text = s.dns ? s.dns.secondary : "1.0.0.1"
        routes = ""
        clearRoutes.checked = false
        confirming = false
        editing = true
    }

    function publish() {
        const s = { failover: failover.checked }
        if (manageAuto.checked) s.autoConnect = autoConnect.checked
        if (manageKill.checked) s.killSwitch = kill.checked
        if (manageDns.checked)
            s.dns = { amnezia: amneziaDns.checked, primary: primary.textField.text.trim(), secondary: secondary.textField.text.trim() }
        if (clearRoutes.checked) s.routes = { mode: 0, prefixes: [] }
        HomeDevices.publish(s, routes)
        confirming = false
    }

    FileDialog {
        id: selectRoutes
        nameFilters: [qsTr("Список Amnezia (*.json)")]
        onAccepted: {
            root.routes = selectedFile
            clearRoutes.checked = false
        }
    }

    FileDialog {
        id: selectInstaller
        nameFilters: [qsTr("Обновления Home (*.zip *.exe)")]
        onAccepted: root.installer = selectedFile
    }

    H3TextType {
        Layout.fillWidth: true
        Layout.topMargin: 12
        text: qsTr("Общие настройки")
    }

    ButtonType {
        Layout.fillWidth: true
        text: root.editing ? qsTr("Закрыть редактор") : qsTr("Изменить для всех")
        enabled: !root.info.busy && root.info.synced
        variant: ButtonType.Secondary
        onClicked: {
            if (root.editing) root.editing = false
            else root.showForm()
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.editing
        enabled: !root.info.busy && !root.confirming
        spacing: 16

        SwitchType {
            id: failover
            Layout.fillWidth: true
            text: qsTr("Переключать AmneziaWG и XRay")
            descriptionText: qsTr("На своих серверах с обоими профилями")
        }

        SwitchType {
            id: manageKill
            Layout.fillWidth: true
            text: qsTr("Управлять Kill Switch на компьютерах")
        }

        SwitchType {
            id: kill
            Layout.fillWidth: true
            visible: manageKill.checked
            text: qsTr("Блокировать трафик при обрыве VPN")
        }

        SwitchType {
            id: manageAuto
            Layout.fillWidth: true
            text: qsTr("Управлять автоподключением на компьютерах")
        }

        SwitchType {
            id: autoConnect
            Layout.fillWidth: true
            visible: manageAuto.checked
            text: qsTr("Подключать VPN при запуске")
        }

        SwitchType {
            id: manageDns
            Layout.fillWidth: true
            text: qsTr("Общие DNS-серверы")
        }

        SwitchType {
            id: amneziaDns
            visible: manageDns.checked
            Layout.fillWidth: true
            text: qsTr("Использовать Amnezia DNS, если доступен")
        }

        TextFieldType {
            id: primary
            visible: manageDns.checked
            Layout.fillWidth: true
            headerText: qsTr("Основной DNS · IPv4")
        }

        TextFieldType {
            id: secondary
            visible: manageDns.checked
            Layout.fillWidth: true
            headerText: qsTr("Запасной DNS · IPv4")
        }

        SmallTextType {
            Layout.fillWidth: true
            wrapMode: Text.WrapAnywhere
            textFormat: Text.PlainText
            text: root.routes.toString() ? decodeURIComponent(root.routes.toString().split("/").pop())
                : root.info.prefixCount > 0 ? qsTr("Общих исключений из VPN · %1").arg(root.info.prefixCount)
                : qsTr("Загрузите JSON со списком IPv4 или подсетей, которые должны идти напрямую. Личные правила сохранятся.")
        }

        ButtonType {
            Layout.fillWidth: true
            text: qsTr("Выбрать список исключений из VPN")
            variant: ButtonType.Secondary
            onClicked: selectRoutes.open()
        }

        SwitchType {
            id: clearRoutes
            Layout.fillWidth: true
            text: qsTr("Очистить общий список и отключить разделение по сайтам")
            onToggled: if (checked) root.routes = ""
        }
    }

    SmallTextType {
        Layout.fillWidth: true
        visible: root.editing && root.confirming
        text: qsTr("Опубликовать для всех привязанных устройств, включая этот Mac? Настройки применятся при следующем подключении после синхронизации.")
    }

    ButtonType {
        Layout.fillWidth: true
        visible: root.editing
        enabled: root.info.synced && !root.info.busy
        text: root.confirming ? qsTr("Подтвердить публикацию") : qsTr("Применить для всех")
        onClicked: {
            if (root.confirming) root.publish()
            else root.confirming = true
        }
    }

    H3TextType {
        Layout.fillWidth: true
        Layout.topMargin: 12
        text: qsTr("Обновления клиентов")
    }

    SmallTextType {
        Layout.fillWidth: true
        text: qsTr("macOS · %1\nWindows x64 · %2\nУстановку подтверждают на устройстве. Обновления iPhone устанавливаются через Apple.")
              .arg(root.info.versions.macos || qsTr("нет пакета")).arg(root.info.versions.windows || qsTr("нет пакета"))
    }

    ButtonType {
        Layout.fillWidth: true
        enabled: !root.info.busy
        variant: ButtonType.Secondary
        text: qsTr("Выбрать пакет Home")
        onClicked: selectInstaller.open()
    }

    SmallTextType {
        Layout.fillWidth: true
        visible: !!root.installer.toString()
        textFormat: Text.PlainText
        wrapMode: Text.WrapAnywhere
        text: qsTr("Подписывайте только проверенные сборки. Файл получат все устройства этой платформы.\n%1").arg(decodeURIComponent(root.installer.toString().split("/").pop()))
    }

    ButtonType {
        Layout.fillWidth: true
        visible: !!root.installer.toString()
        enabled: !root.info.busy
        text: qsTr("Подписать и опубликовать")
        onClicked: {
            HomeDevices.upload(root.installer)
            root.installer = ""
        }
    }
}
