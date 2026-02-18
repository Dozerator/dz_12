import os
import subprocess
import pandas as pd
import matplotlib.pyplot as plt

# 1. Этап: Загрузка данных
file_name = 'dhcp.pcapng'

print(f"Анализируем {file_name} встроенными средствами macOS...")

try:
    # Используем системный tcpdump для извлечения IP-адресов без лишних библиотек
    # Команда вытаскивает только колонку с IP отправителя
    cmd = f"tcpdump -r {file_name} -n | awk '{{print $3}}' | cut -d. -f1-4"
    result = subprocess.check_output(cmd, shell=True, text=True)
    
    # Очистка данных
    ip_list = [ip.strip() for ip in result.split('\n') if ip.strip() and not ip.startswith('reading')]

    if not ip_list:
        print("Данные не найдены. Проверьте наличие файла dhcp.pcapng")
    else:
        # 2. Этап: Извлечение артефактов (Pandas)
        df = pd.DataFrame(ip_list, columns=['Source_IP'])
        top_10 = df['Source_IP'].value_counts().head(10)
        
        # Сохраняем текстовый отчет (артефакты)
        df.to_csv('artifacts_report.csv', index=False)
        print("Артефакты сохранены в 'artifacts_report.csv'")

        # 3. Этап: Визуализация
        plt.figure(figsize=(10, 6))
        top_10.plot(kind='barh', color='skyblue')
        plt.title(f'Топ-10 активных IP из {file_name}')
        plt.xlabel('Количество пакетов')
        plt.gca().invert_yaxis()
        plt.tight_layout()
        
        # Сохраняем график для GitHub
        plt.savefig('forensics_plot.png')
        print("График сохранен в 'forensics_plot.png'")
        
        plt.show()

except Exception as e:
    print(f"Ошибка: {e}. Убедитесь, что файл dhcp.pcapng находится в папке со скриптом.")