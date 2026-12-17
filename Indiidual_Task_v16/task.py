import pandas as pd
import matplotlib.pyplot as plt


tracks = pd.read_csv("tracks.csv")
users = pd.read_csv('users.csv')
logs = pd.read_csv('listen_log.csv')
print(type(tracks))

print("Прочитані пісні:")
print(tracks)

print("\nПрочитані користувачі:")
print(users)

print("\nПрочитані логи:")
print(logs)
print(type(logs['дата_час'].iloc[0]))

logs['дата_час'] = pd.to_datetime(logs['дата_час'])
print(type(logs['дата_час'].iloc[0]))

df = logs.merge(tracks, on='id-треку', how='left')
df = df.merge(users, on='id-юзера', how='left')

print(df.to_string())
print(df.columns)



# A
user_time_min = (df.groupby('id-юзера')['тривалість'].sum()/60).round(2).reset_index(name = 'хвилини')
print("a) Загальний час прослуховування кожним користувачем (хв):")
print(user_time_min)
print(type(user_time_min))


# B
print(df['назва'])
track_counts = df['назва'].value_counts()
top_track_name = track_counts.idxmax()
top_track_plays = track_counts.max()

print("\nb) Кількість прослуховувань кожного треку:")
print(track_counts)
print("Найпопулярніший трек: '" + top_track_name + "' (" + str(top_track_plays) + " прослуховувань)")


# C
df['день_тижня'] = df['дата_час'].dt.day_name()
plays_by_day = df.groupby('день_тижня').size()
print(plays_by_day)


min_day = plays_by_day.idxmin()
min_count = plays_by_day.min()
print("\nc) Найменш активний день тижня за кількістю прослуховувань: " + min_day + " (" + str(min_count) + " прослуховувань)")


# D
df['коротка_назва'] = df['назва'].str[:10]
print(df.columns)
print(df[['коротка_назва', 'назва']])


# E
df_premium = df[df['підписка'] == 'Premium']
print(df_premium.to_string())
print(df_premium.columns)
premium_track = df_premium.groupby(['id-юзера', 'назва']).size().reset_index(name = 'прослуховування')
print(premium_track)
fav_song_users = premium_track.sort_values(['id-юзера', 'прослуховування'], ascending=[True, False]).drop_duplicates(subset = ['id-юзера'], keep='first')
print("\ne) Улюблена пісня кожного користувача з Premium підписки:")
print(fav_song_users)


# F
artists_sorted = df['виконавець'].drop_duplicates().sort_values().reset_index(drop=True)
print("\nf) Всі виконавці в алфавітному порядку:")
print(artists_sorted)


# G
print(plays_by_day)
days_order = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']

plays_by_day_ordered = plays_by_day.reindex(days_order)
print(plays_by_day_ordered)
plays_by_day_ordered.plot(kind='bar', color='skyblue', edgecolor='black', figsize=(9, 5))

plt.title('Активність користувачів по днях тижня')
plt.xlabel('День тижня')
plt.ylabel('Кількість прослуховувань') 
plt.tight_layout()       
plt.savefig('activity_by_day.png')


# H
country_counts = users['країна'].value_counts()

print("\nh) Розподіл користувачів за країнами:")
print(country_counts)

plt.figure(figsize=(6, 6))
country_counts.plot(
    kind='pie',
    autopct='%1.1f%%',   
)

plt.title('Розподіл користувачів за країнами')
plt.tight_layout()
plt.savefig('users_by_country.png')  