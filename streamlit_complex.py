import sqlite3
import hashlib
import os
import hmac
import datetime

conn = sqlite3.connect('users_data.db')
cursor = conn.cursor()

 
cursor.execute('''
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    password TEXT
)
''')
 
cursor.execute('''
CREATE TABLE IF NOT EXISTS raport (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT,
    valoare INTEGER,
    categorie TEXT,
    data DATE
)
''')
conn.commit()

def hash_password(password, salt=None):
    """Intoarce 'salt$hash'. Salt nou, aleator, daca nu e dat unul."""
    if salt is None:
        salt = os.urandom(16)
    hash = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return f"{salt.hex()}${hash.hex()}"

def verify_password(password, stored):
    """Compara parola introdusa cu valoarea 'salt$hash' din baza de date."""
    try:
        salt_hex, _ = stored.split('$')
        salt = bytes.fromhex(salt_hex)
    except (ValueError, AttributeError):
        return False
    # compare_digest evita scurgerea de informatie prin timpul de comparare
    return hmac.compare_digest(hash_password(password, salt), stored)

def register_user(username, password):
    cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hash_password(password)))
    conn.commit()

def login_user(username, password):
    cursor.execute("SELECT * FROM users WHERE username=?", (username,))
    rezultat = cursor.fetchone()
    if rezultat and verify_password(password, rezultat[2]):
        return rezultat
    return None

import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

st.title("Sistem securizat Streamlit + SQLite")

if 'user' in st.session_state:
    user = st.session_state['user']
    st.sidebar.write(f"Conectat ca **{user}**")
    if st.sidebar.button("Iesi"):
        del st.session_state['user']
        st.rerun()

    # Dashboard
    st.subheader(":bar_chart: Dashboard")
    val = st.number_input("Introdu valoare")
    cat = st.selectbox("Categorie", ["Alimente", "Transport", "Distractie"])
    if st.button(":inbox_tray: Salveaza"):
        data_curenta = datetime.date.today().isoformat()
        cursor.execute("INSERT INTO raport (user, valoare, categorie, data) VALUES (?, ?, ?, ?)", (user, val, cat, data_curenta))
        conn.commit()
        st.success("Date salvate!")

    # Vizualizare
    st.subheader(":mag: Istoric cheltuieli")
    df = pd.read_sql_query("SELECT * FROM raport WHERE user=?", conn, params=(user,))
    st.dataframe(df)

    if not df.empty:
        df['data'] = pd.to_datetime(df['data'])
        ani_disponibili = sorted(df['data'].dt.year.unique())
        an = st.sidebar.selectbox("Filtreaza An", ani_disponibili)
        luni_disponibile = sorted(df[df['data'].dt.year == an]['data'].dt.month.unique())
        luna = st.sidebar.selectbox("Filtreaza Luna", luni_disponibile)
        df = df[(df['data'].dt.year == an) & (df['data'].dt.month == luna)]


    st.subheader("Stergere inregistrare")
    id_de_sters = st.number_input("Introdu Id-ul liniei pentru stergere", min_value=1, step=1)
    if st.button("Stergere inregistrarea"):
        cursor.execute("DELETE FROM raport WHERE id=? AND user=?", (id_de_sters,user))
        conn.commit()
        st.rerun()

    # Grafic
    if not df.empty:
        
        fig, ax = plt.subplots()
        df.groupby('categorie')['valoare'].sum().plot(kind='bar', ax=ax)
        st.pyplot(fig)

    # Export
    st.download_button("Exporta CSV", df.to_csv(index=False), file_name="raport.csv")

    st.stop()

menu = ["Login", "Register"]
choice = st.sidebar.selectbox("Meniu", menu)

if choice == "Register":
    st.subheader("Creare cont")
    user = st.text_input("Username")
    pw = st.text_input("Parola", type="password")
    if st.button("Creeaza cont"):
        register_user(user, pw)
        st.success("Cont creat cu succes!")
 
elif choice == "Login":
    st.subheader(":lock: Autentificare")
    user = st.text_input("Username")
    pw = st.text_input("Parola", type="password")
    if st.button("Intra"):
        rezultat = login_user(user, pw)
        if rezultat:
            st.session_state['user'] = user
            st.rerun()
        else:
            st.error("Utilizator sau parola gresita")