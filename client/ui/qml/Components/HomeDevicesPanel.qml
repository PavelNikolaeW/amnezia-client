import QtQuick
import QtQuick.Layouts

import Style 1.0

import "../Config"
import "../Controls2"
import "../Controls2/TextTypes"

ColumnLayout {
    id: root

    readonly property var info: HomeDevices.state
    property string removing: ""
    property bool copied: false
    spacing: 12

    Connections {
        target: HomeDevices
        function onPackageReady(folder) { Qt.openUrlExternally(folder) }
    }

    SmallTextType {
        Layout.fillWidth: true
        text: root.info.paired
              ? qsTr("%1 · версия %2 · %3").arg(root.info.name).arg(root.info.version)
                                          .arg(root.info.admin ? qsTr("Управляющий Mac") : qsTr("Устройство"))
              : qsTr("Подключитесь к домашнему AmneziaWG. На управляющем Mac создайте приглашение и вставьте код ниже.")
        textFormat: Text.PlainText
    }

    SmallTextType {
        Layout.fillWidth: true
        visible: text.length > 0
        color: root.info.synced ? AmneziaStyle.color.statusSuccess : AmneziaStyle.color.textPrimary
        text: root.info.message
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !root.info.paired
        spacing: 12

        TextFieldType {
            id: label
            Layout.fillWidth: true
            headerText: qsTr("Имя устройства")
            placeholderText: qsTr("Например, домашний ноутбук")
            textField.maximumLength: 32
        }

        TextFieldType {
            id: invitation
            Layout.fillWidth: true
            headerText: qsTr("Одноразовый код")
            passwordToggle: true
            textField.maximumLength: 650
            textField.inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhSensitiveData
        }

        SmallTextType {
            Layout.fillWidth: true
            text: qsTr("Доверяйте только своему Mac. Он увидит имя, платформу, версию и протокол. Общие настройки применятся при следующем подключении. Установка обновлений останется за вами.")
        }

        ButtonType {
            Layout.fillWidth: true
            text: qsTr("Привязать устройство")
            enabled: !root.info.busy && label.textField.text.trim().length > 0 && invitation.textField.text.trim().length > 0
            onClicked: {
                HomeDevices.join(invitation.textField.text, label.textField.text)
                invitation.textField.clear()
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.info.paired
        spacing: 12

        SmallTextType {
            Layout.fillWidth: true
            text: {
                if (!root.info.revision) return qsTr("Общие настройки ещё не опубликованы")
                if (root.info.revision > root.info.applied)
                    return qsTr("Настройки №%1 применятся при следующем подключении Home").arg(root.info.revision)
                return qsTr("Применены настройки №%1").arg(root.info.applied)
            }
        }

        ButtonType {
            Layout.fillWidth: true
            text: qsTr("Проверить сейчас")
            variant: ButtonType.Secondary
            enabled: !root.info.busy
            loading: root.info.busy
            onClicked: HomeDevices.sync()
        }

        ButtonType {
            Layout.fillWidth: true
            visible: !!root.info.update
            enabled: !root.info.busy
            text: qsTr("Скачать и проверить %1").arg(root.info.update)
            onClicked: HomeDevices.download()
        }

        SmallTextType {
            Layout.fillWidth: true
            visible: !!root.info.update
            text: qsTr("Откройте проверенный пакет вручную, когда будете готовы прервать VPN.")
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.info.admin
        spacing: 12

        H3TextType {
            Layout.fillWidth: true
            text: qsTr("Привязаны · %1").arg(root.info.devices.length)
        }

        Repeater {
            model: root.info.devices
            delegate: ColumnLayout {
                id: row
                required property var modelData
                readonly property bool recent: root.info.synced && Date.now() / 1000 - modelData.seen < 150
                Layout.fillWidth: true
                spacing: 6

                ListItemType {
                    Layout.fillWidth: true
                    text: row.modelData.name + " · " + row.modelData.platform
                    overline: row.recent ? qsTr("На связи") : qsTr("Последняя связь %1").arg(Qt.formatDateTime(new Date(row.modelData.seen * 1000), "dd.MM HH:mm"))
                    subtitle: {
                        const d = row.modelData
                        const protocol = d.protocol === "unknown" ? qsTr("панель") : d.protocol === "offline" ? qsTr("VPN выключен") : d.protocol
                        const settings = !root.info.revision ? "" : d.applied === root.info.revision ? qsTr(" · применено №%1").arg(d.applied) : qsTr(" · ожидает №%1").arg(root.info.revision)
                        const update = root.info.versions[d.platform]
                        return d.version + " · " + protocol + settings + (update && update !== d.version ? qsTr("\nОпубликовано %1").arg(update) : "")
                    }
                    maximumLineCount: 4
                    interactive: row.modelData.id !== "admin"
                    trailingIconSource: interactive ? "qrc:/images/controls/trash.svg" : ""
                    onClicked: root.removing = root.removing === row.modelData.id ? "" : row.modelData.id
                }

                ButtonType {
                    visible: root.removing === row.modelData.id && row.modelData.id !== "admin"
                    Layout.fillWidth: true
                    text: qsTr("Отвязать от управления, сохранить VPN")
                    variant: ButtonType.Destructive
                    enabled: !root.info.busy
                    onClicked: {
                        HomeDevices.revoke(row.modelData.id)
                        root.removing = ""
                    }
                }
            }
        }

        ButtonType {
            Layout.fillWidth: true
            enabled: !root.info.busy
            text: root.info.code ? qsTr("Скрыть приглашение") : qsTr("Добавить устройство")
            onClicked: {
                root.copied = false
                if (root.info.code) HomeDevices.hideInvite()
                else HomeDevices.invite()
            }
        }

        QrCodeCard {
            Layout.fillWidth: true
            Layout.maximumWidth: 340
            Layout.alignment: Qt.AlignHCenter
            visible: !!root.info.code
            source: root.info.qr
        }

        ButtonType {
            Layout.fillWidth: true
            visible: !!root.info.code
            text: root.copied ? qsTr("Код скопирован") : qsTr("Скопировать одноразовый код")
            variant: ButtonType.Secondary
            onClicked: {
                GC.copyToClipBoard(root.info.code)
                root.copied = true
            }
        }

        HomePublication {
            Layout.fillWidth: true
            info: root.info
        }
    }

    ButtonType {
        Layout.fillWidth: true
        visible: root.info.paired && !root.info.admin
        enabled: !root.info.busy
        variant: ButtonType.Text
        destructive: true
        text: root.removing === "self" ? qsTr("Подтвердить отвязку") : qsTr("Отвязать это устройство")
        onClicked: {
            if (root.removing === "self") HomeDevices.leave()
            root.removing = "self"
        }
    }
}
